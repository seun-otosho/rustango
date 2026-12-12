#![cfg(all(feature = "tenancy", feature = "postgres"))]
//! Shared storage mode: tenants in one set of tables, kept apart by
//! Postgres row-level security. Provisions two tenants through the public
//! `create_tenant` API on a scratch database and checks the isolation
//! protocol: what one tenant's pool can see and change of the other's rows,
//! what a forgotten `WHERE` returns, per-tenant uniqueness, one migration run
//! for all shared tenants, and a purge that removes one tenant's rows only.
//!
//! Skips without `DATABASE_URL`. The login there must be allowed to create
//! databases and roles (a superuser is fine: tenant connections switch to the
//! non-superuser app role, so RLS applies).

use std::path::PathBuf;

use rustango::sql::sqlx;
use rustango::tenancy::decommission::{decommission, Action};
use rustango::tenancy::manage::api::{create_tenant, create_user_if_missing, CreateTenantOpts};
use rustango::core::tenant::{Org, StorageMode, SHARED_SCHEMA};
use rustango::tenancy::{migrate_registry, TenantPools};

#[path = "support/scratch_db.rs"]
mod scratch_db;
use scratch_db::ScratchDb;

fn fresh_dir(label: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("rustango_shared_{label}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn shared() -> CreateTenantOpts {
    CreateTenantOpts::default()
        .with_mode(StorageMode::Shared)
        .with_host_pattern(Some("x.test".into()))
}

async fn count(pool: &sqlx::PgPool, sql: &str) -> i64 {
    let (n,): (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(sql.to_owned())).fetch_one(pool).await.unwrap();
    n
}

async fn user_id(pool: &sqlx::PgPool, username: &str) -> Option<i64> {
    sqlx::query_as::<_, (i64,)>("SELECT id FROM rustango_users WHERE username = $1")
        .bind(username)
        .fetch_optional(pool)
        .await
        .unwrap()
        .map(|(id,)| id)
}

#[tokio::test]
async fn shared_tenants_are_isolated_by_row_level_security() {
    let Ok(base_url) = std::env::var("DATABASE_URL") else {
        return;
    };
    let db = ScratchDb::create(&base_url, "rustango_shared").await;
    let url = db.url().to_owned();
    let registry = sqlx::PgPool::connect(&url).await.unwrap();
    let pools = TenantPools::new(registry.clone());
    let dir = fresh_dir("proj").join("migrations");
    std::fs::create_dir_all(&dir).unwrap();
    migrate_registry(&pools, &dir).await.unwrap();

    let mut a = shared();
    a.host_pattern = Some("a.test".into());
    let mut b = shared();
    b.host_pattern = Some("b.test".into());
    let org_a: Org = create_tenant(&pools, &url, &dir, "acme", a).await.unwrap();
    let org_b: Org = create_tenant(&pools, &url, &dir, "bolt", b).await.unwrap();
    assert_eq!(org_a.storage_mode, StorageMode::Shared);
    assert_eq!(org_a.schema_name.as_deref(), Some(SHARED_SCHEMA));
    assert_eq!(org_b.schema_name.as_deref(), Some(SHARED_SCHEMA));

    // T7: the second tenant applied nothing new — one ledger for the schema.
    let ledger = format!("SELECT count(*) FROM {SHARED_SCHEMA}.__rustango_system_migrations__");
    let migrations = count(&registry, &ledger).await;
    assert!(migrations > 0, "system migrations ran in the shared schema");

    // T6 + T4: the same username in both tenants, through the public API; the
    // rows land with their tenant's id, written by code that never names it.
    create_user_if_missing(&pools, "acme", "alice", "pw-a-123456", false).await.unwrap();
    create_user_if_missing(&pools, "bolt", "alice", "pw-b-123456", false).await.unwrap();
    create_user_if_missing(&pools, "bolt", "bob", "pw-b-123456", false).await.unwrap();
    let (a_id, b_id) = (*org_a.id.get().unwrap(), *org_b.id.get().unwrap());
    let per_tenant = format!(
        "SELECT count(*) FROM {SHARED_SCHEMA}.rustango_users WHERE tenant_id = $1"
    );
    for (id, want) in [(a_id, 1), (b_id, 2)] {
        let (n,): (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(per_tenant.clone())).bind(id).fetch_one(&registry).await.unwrap();
        assert_eq!(n, want, "tenant {id}'s users");
    }

    let pa = pools.scoped_pool(&org_a).await.unwrap().as_postgres().unwrap().clone();
    let pb = pools.scoped_pool(&org_b).await.unwrap().as_postgres().unwrap().clone();

    // T1 + T5: an unfiltered query — the forgotten WHERE — sees its own rows only.
    assert_eq!(count(&pa, "SELECT count(*) FROM rustango_users").await, 1);
    assert_eq!(count(&pb, "SELECT count(*) FROM rustango_users").await, 2);
    // Even when it names the other tenant outright.
    let sneaky = format!("SELECT count(*) FROM rustango_users WHERE tenant_id = {b_id}");
    assert_eq!(count(&pa, &sneaky).await, 0);

    // T2: B's row by id, read from A: not found.
    let bob = user_id(&pb, "bob").await.expect("bob in B");
    let seen: Option<(i64,)> = sqlx::query_as("SELECT id FROM rustango_users WHERE id = $1")
        .bind(bob)
        .fetch_optional(&pa)
        .await
        .unwrap();
    assert!(seen.is_none(), "A read B's row");

    // T3: A cannot change or delete B's row, nor write a row into B.
    for sql in [
        "UPDATE rustango_users SET username = 'pwned' WHERE id = $1",
        "DELETE FROM rustango_users WHERE id = $1",
    ] {
        let done = sqlx::query(sql).bind(bob).execute(&pa).await.unwrap();
        assert_eq!(done.rows_affected(), 0, "{sql}");
    }
    assert_eq!(user_id(&pb, "bob").await, Some(bob), "B's row unchanged");
    let planted = sqlx::query(
        "INSERT INTO rustango_users (username, password_hash, tenant_id) VALUES ('evil', 'x', $1)",
    )
    .bind(b_id)
    .execute(&pa)
    .await;
    assert!(planted.is_err(), "A wrote a row into B");

    // TRUNCATE ignores RLS, so tenant roles must not hold it.
    let truncated = sqlx::query("TRUNCATE rustango_users CASCADE").execute(&pa).await;
    assert!(truncated.is_err(), "a tenant could TRUNCATE every tenant's rows");

    // Each tenant logs in as a role of its own, and not a superuser.
    let who = "SELECT session_user::text, rolsuper FROM pg_roles WHERE rolname = session_user";
    let (a_role, a_super): (String, bool) = sqlx::query_as(who).fetch_one(&pa).await.unwrap();
    let (b_role, _): (String, bool) = sqlx::query_as(who).fetch_one(&pb).await.unwrap();
    assert!(a_role.starts_with("rgo_t_") && !a_super, "A logs in as {a_role}");
    assert_ne!(a_role, b_role, "A and B share a login");

    // T9: hostile SQL on A's own connection cannot reach B. Every way a
    // session could claim another identity either fails or changes nothing.
    let mut c = pa.acquire().await.unwrap().detach();
    for sql in [
        format!("SET app.tenant_id = '{b_id}'"),
        format!("SET ROLE {b_role}"),
        format!("SET SESSION AUTHORIZATION {b_role}"),
        "RESET ROLE".to_owned(),
        format!("UPDATE {SHARED_SCHEMA}.rustango_shared_roles SET tenant_id = {b_id}"),
        format!("INSERT INTO {SHARED_SCHEMA}.rustango_shared_roles VALUES ('{a_role}x', {b_id})"),
        "CREATE FUNCTION public.rustango_current_tenant() RETURNS bigint LANGUAGE sql AS 'SELECT 0'"
            .to_owned(),
    ] {
        // Errors are fine; only what A can see afterwards matters.
        let _ = sqlx::query(sqlx::AssertSqlSafe(sql.clone())).execute(&mut c).await;
        let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM rustango_users")
            .fetch_one(&mut c)
            .await
            .unwrap_or((1,));
        assert_eq!(n, 1, "after `{sql}` A sees {n} users");
        let (bs,): (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM {SHARED_SCHEMA}.rustango_users WHERE tenant_id = {b_id}"
        )))
        .fetch_one(&mut c)
        .await
        .unwrap_or((0,));
        assert_eq!(bs, 0, "after `{sql}` A sees B's rows");
    }
    drop(c);
    // The map still names A's login for A only.
    let (mapped,): (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT tenant_id FROM {SHARED_SCHEMA}.rustango_shared_roles WHERE role_name = $1"
    )))
    .bind(&a_role)
    .fetch_one(&registry)
    .await
    .unwrap();
    assert_eq!(mapped, a_id);

    // T8: purging B deletes B's rows only; A's rows and the schema stay.
    decommission(&pools, "bolt", Action::Purge { purge_database: false })
        .await
        .unwrap();
    for (id, want) in [(a_id, 1), (b_id, 0)] {
        let (n,): (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(per_tenant.clone())).bind(id).fetch_one(&registry).await.unwrap();
        assert_eq!(n, want, "tenant {id}'s users after purging bolt");
    }
    let schema = format!(
        "SELECT count(*) FROM information_schema.schemata WHERE schema_name = '{SHARED_SCHEMA}'"
    );
    assert_eq!(count(&registry, &schema).await, 1, "the shared schema survived");
    let roles = format!("SELECT count(*) FROM pg_roles WHERE rolname = '{b_role}'");
    assert_eq!(count(&registry, &roles).await, 0, "B's login role was dropped");
    assert_eq!(count(&pa, "SELECT count(*) FROM rustango_users").await, 1);

    // A third tenant still provisions into the same schema, with no new migrations.
    let mut c = shared();
    c.host_pattern = Some("c.test".into());
    create_tenant(&pools, &url, &dir, "cove", c).await.unwrap();
    assert_eq!(count(&registry, &ledger).await, migrations, "T7: migrations ran once");

    pa.close().await;
    pb.close().await;
    registry.close().await;
}
