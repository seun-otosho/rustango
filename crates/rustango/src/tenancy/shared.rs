//! Shared storage mode: many tenants in one set of tables, kept apart by
//! Postgres row-level security.
//!
//! A shared tenant lives in one schema of the registry database
//! ([`super::org::SHARED_SCHEMA`] unless its `schema_name` says
//! otherwise), next to every other shared tenant. After migrations, every
//! table there (but the migration ledgers and the role map) is made
//! tenant-scoped by [`secure_tables`]:
//!
//! * a `tenant_id BIGINT NOT NULL` column defaulting to the connected
//!   tenant, so inserts need no code change;
//! * `ENABLE` + `FORCE ROW LEVEL SECURITY` and one policy,
//!   `tenant_id = rustango_current_tenant()`, for reads and writes;
//! * every unique constraint and unique index widened to
//!   `(tenant_id, …)`, so two tenants may both have a `home` slug.
//!
//! **Who a connection is decides the tenant.** Each shared tenant logs in as
//! a LOGIN role of its own (schema mode's `rgo_t_*` roles, keyed by org
//! instead of schema; see [`super::schema_role`]). `rustango_current_tenant()`
//! is a `SECURITY DEFINER` function that maps `session_user` to a tenant
//! through `rustango_shared_roles`, a table only the registry login writes.
//! `session_user` cannot be changed from SQL, and a login role has no other
//! role to `SET ROLE` to, so tenant SQL — a forgotten filter, raw SQL, even a
//! hostile `SET` — cannot reach another tenant's rows. A login with no row in
//! the map (the registry, say) sees no rows and cannot insert.
//!
//! Tenant roles get rows only (no `TRUNCATE`, which row-level security does
//! not cover, and no `TRIGGER` or `REFERENCES`).

use crate::sql::Dialect as _;
use crate::tenancy::TenancyError;
use sqlx::PgPool;

/// The column holding the owning tenant's `rustango_orgs.id`.
pub(crate) const TENANT_COLUMN: &str = "tenant_id";
/// Login role → tenant id. Written by the registry login only.
pub(crate) const ROLE_MAP: &str = "rustango_shared_roles";
/// `SECURITY DEFINER`: `session_user`'s tenant, or NULL.
const CURRENT_TENANT_FN: &str = "rustango_current_tenant";
/// The one policy [`secure_tables`] puts on each table.
const POLICY: &str = "rustango_tenant_isolation";
/// Tables that stay unscoped: migration state and the role map are the schema's.
const UNSCOPED: &[&str] = &[
    crate::migrate::LEDGER_TABLE,
    crate::migrate::SYSTEM_LEDGER_TABLE,
    ROLE_MAP,
];

fn q(ident: &str) -> String {
    crate::sql::Postgres.quote_ident(ident)
}

async fn exec(pool: &PgPool, sql: &str) -> Result<(), TenancyError> {
    crate::sql::audited::query(sql.to_owned()).execute(pool).await?;
    Ok(())
}

/// The key a shared tenant's login role is derived from: its org id, which
/// a slug rename doesn't change.
pub(crate) fn role_key(org: &crate::core::tenant::Org) -> Result<String, TenancyError> {
    Ok(format!("shared\u{0}{}", tenant_id(org)?))
}

/// `<schema>.rustango_current_tenant()`, quoted.
fn current_tenant(schema: &str) -> String {
    format!("{}.{}()", q(schema), q(CURRENT_TENANT_FN))
}

/// `CREATE SCHEMA IF NOT EXISTS`. An existing schema is adopted, never
/// refused: every shared tenant after the first one finds it there.
pub(crate) async fn ensure_schema(registry: &PgPool, schema: &str) -> Result<(), TenancyError> {
    exec(registry, &format!("CREATE SCHEMA IF NOT EXISTS {}", q(schema))).await
}

/// The role map and the tenant function. After migrations, not before: a
/// table in a schema with no ledger yet reads as another app's schema.
/// Idempotent.
async fn ensure_role_map(registry: &PgPool, schema: &str) -> Result<(), TenancyError> {
    let s = q(schema);
    let map = format!("{s}.{}", q(ROLE_MAP));
    exec(
        registry,
        &format!(
            "CREATE TABLE IF NOT EXISTS {map} (role_name TEXT PRIMARY KEY, \
             tenant_id BIGINT NOT NULL UNIQUE)"
        ),
    )
    .await?;
    exec(registry, &format!("REVOKE ALL ON {map} FROM PUBLIC")).await?;
    // SECURITY DEFINER reads the map as its owner; session_user is still the
    // login, which no SQL can change. Pinned search_path: nothing resolves
    // through a schema a tenant could create in.
    exec(
        registry,
        &format!(
            "CREATE OR REPLACE FUNCTION {f} RETURNS BIGINT LANGUAGE sql STABLE \
             SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS \
             $$ SELECT tenant_id FROM {map} WHERE role_name = session_user $$",
            f = current_tenant(schema)
        ),
    )
    .await
}

/// Map `role` to `tenant_id` (replacing any earlier mapping of either).
pub(crate) async fn map_role(
    registry: &PgPool,
    schema: &str,
    role: &str,
    tenant_id: i64,
) -> Result<(), TenancyError> {
    let map = format!("{}.{}", q(schema), q(ROLE_MAP));
    let mut tx = registry.begin().await?;
    crate::sql::audited::query(format!("DELETE FROM {map} WHERE tenant_id = $1 AND role_name <> $2"))
        .bind(tenant_id)
        .bind(role)
        .execute(&mut *tx)
        .await?;
    crate::sql::audited::query(format!(
        "INSERT INTO {map} (role_name, tenant_id) VALUES ($1, $2) \
         ON CONFLICT (role_name) DO UPDATE SET tenant_id = EXCLUDED.tenant_id"
    ))
    .bind(role)
    .bind(tenant_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Take back from `role` the rights on the role map that granting it every
/// table in the schema gave it.
pub(crate) async fn deny_map(registry: &PgPool, schema: &str, role: &str) -> Result<(), TenancyError> {
    exec(registry, &format!("REVOKE ALL ON {}.{} FROM {}", q(schema), q(ROLE_MAP), q(role))).await
}

/// Forget `tenant_id`'s login: from now on it sees no rows.
pub(crate) async fn unmap_tenant(
    registry: &PgPool,
    schema: &str,
    tenant_id: i64,
) -> Result<(), TenancyError> {
    let map = format!("{}.{}", q(schema), q(ROLE_MAP));
    crate::sql::audited::query(format!("DELETE FROM {map} WHERE tenant_id = $1"))
        .bind(tenant_id)
        .execute(registry)
        .await?;
    Ok(())
}

/// The tables in `schema` that [`secure_tables`] scopes.
async fn scoped_tables(pool: &PgPool, schema: &str) -> Result<Vec<String>, TenancyError> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT tablename::text FROM pg_tables WHERE schemaname = $1 ORDER BY tablename",
    )
    .bind(schema)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(t,)| t)
        .filter(|t| !UNSCOPED.contains(&t.as_str()))
        .collect())
}

/// Make every table in `schema` tenant-scoped (see the module docs). Run it
/// after each migration of the schema: a new table is scoped the first time,
/// an already-scoped one is left as it is. Run as the registry login, which
/// owns the tables.
///
/// `owner` is the tenant that rows already in a table are given when its
/// `tenant_id` column is added: rows written by the migrations that just made
/// it, on behalf of the tenant being provisioned.
pub(crate) async fn secure_tables(
    registry: &PgPool,
    schema: &str,
    owner: i64,
) -> Result<(), TenancyError> {
    let s = q(schema);
    let col = q(TENANT_COLUMN);
    let me = current_tenant(schema);
    ensure_role_map(registry, schema).await?;
    for table in scoped_tables(registry, schema).await? {
        let t = format!("{s}.{}", q(&table));
        let mut tx = registry.begin().await?;
        let fresh: bool = sqlx::query_scalar(
            "SELECT NOT EXISTS (SELECT 1 FROM information_schema.columns \
             WHERE table_schema = $1 AND table_name = $2 AND column_name = $3)",
        )
        .bind(schema)
        .bind(&table)
        .bind(TENANT_COLUMN)
        .fetch_one(&mut *tx)
        .await?;
        let mut stmts = Vec::new();
        if fresh {
            // Rows a migration wrote belong to the tenant it ran for.
            stmts.extend([
                format!("ALTER TABLE {t} ADD COLUMN {col} BIGINT"),
                format!("UPDATE {t} SET {col} = {owner}"),
                format!("ALTER TABLE {t} ALTER COLUMN {col} SET NOT NULL"),
            ]);
        }
        stmts.extend([
            format!("ALTER TABLE {t} ALTER COLUMN {col} SET DEFAULT {me}"),
            format!("ALTER TABLE {t} ENABLE ROW LEVEL SECURITY"),
            format!("ALTER TABLE {t} FORCE ROW LEVEL SECURITY"),
            format!("DROP POLICY IF EXISTS {} ON {t}", q(POLICY)),
            format!(
                "CREATE POLICY {} ON {t} USING ({col} = {me}) WITH CHECK ({col} = {me})",
                q(POLICY)
            ),
        ]);
        for sql in stmts {
            crate::sql::audited::query(sql.clone()).execute(&mut *tx).await?;
        }
        widen_uniques(&mut tx, schema, &table).await?;
        tx.commit().await?;
    }
    Ok(())
}

/// Re-create every unique constraint and unique index of `table` that does
/// not already lead with `tenant_id` as `(tenant_id, …)`. The primary key is
/// left alone: ids come from one sequence and are unique across tenants.
async fn widen_uniques(
    tx: &mut sqlx::PgConnection,
    schema: &str,
    table: &str,
) -> Result<(), TenancyError> {
    let (s, t) = (q(schema), q(table));
    // Unique constraints: name and column list, in key order.
    let constraints: Vec<(String, Vec<String>)> = sqlx::query_as(
        "SELECT c.conname::text, \
                array_agg(a.attname::text ORDER BY k.ord) \
         FROM pg_constraint c \
         JOIN pg_class r ON r.oid = c.conrelid \
         JOIN pg_namespace n ON n.oid = r.relnamespace \
         CROSS JOIN LATERAL unnest(c.conkey) WITH ORDINALITY k(attnum, ord) \
         JOIN pg_attribute a ON a.attrelid = r.oid AND a.attnum = k.attnum \
         WHERE n.nspname = $1 AND r.relname = $2 AND c.contype = 'u' \
         GROUP BY c.conname",
    )
    .bind(schema)
    .bind(table)
    .fetch_all(&mut *tx)
    .await?;
    for (name, cols) in constraints {
        if cols.first().map(String::as_str) == Some(TENANT_COLUMN) {
            continue;
        }
        let list = cols.iter().map(|c| q(c)).collect::<Vec<_>>().join(", ");
        for sql in [
            format!("ALTER TABLE {s}.{t} DROP CONSTRAINT {}", q(&name)),
            format!(
                "ALTER TABLE {s}.{t} ADD CONSTRAINT {} UNIQUE ({}, {list})",
                q(&name),
                q(TENANT_COLUMN)
            ),
        ] {
            crate::sql::audited::query(sql.clone()).execute(&mut *tx).await?;
        }
    }
    // Unique indexes that back no constraint (CREATE UNIQUE INDEX …).
    let indexes: Vec<(String, String)> = sqlx::query_as(
        "SELECT i.relname::text, pg_get_indexdef(x.indexrelid) \
         FROM pg_index x \
         JOIN pg_class i ON i.oid = x.indexrelid \
         JOIN pg_class r ON r.oid = x.indrelid \
         JOIN pg_namespace n ON n.oid = r.relnamespace \
         WHERE n.nspname = $1 AND r.relname = $2 AND x.indisunique AND NOT x.indisprimary \
           AND NOT EXISTS (SELECT 1 FROM pg_constraint c WHERE c.conindid = x.indexrelid)",
    )
    .bind(schema)
    .bind(table)
    .fetch_all(&mut *tx)
    .await?;
    for (name, def) in indexes {
        // `CREATE UNIQUE INDEX n ON s.t USING btree (a, b) [WHERE …]`
        let Some(open) = def.find(" (") else { continue };
        let cols = &def[open + 2..];
        if cols.starts_with(TENANT_COLUMN) || cols.starts_with(&q(TENANT_COLUMN)) {
            continue;
        }
        let widened = format!("{}({}, {cols}", &def[..=open], q(TENANT_COLUMN));
        for sql in [format!("DROP INDEX {s}.{}", q(&name)), widened] {
            crate::sql::audited::query(sql.clone()).execute(&mut *tx).await?;
        }
    }
    Ok(())
}

/// Delete every row the tenant behind `tenant` (its own login pool) can see
/// in `schema` — its own, by row-level security — and nothing else: the
/// shared-mode purge and flush. Tables are retried until foreign keys let
/// them go. Returns the rows deleted.
pub(crate) async fn delete_tenant_rows(
    tenant: &crate::sql::Pool,
    schema: &str,
) -> Result<u64, TenancyError> {
    let tenant = tenant
        .as_postgres()
        .ok_or_else(|| TenancyError::Validation("shared mode needs a Postgres pool".into()))?;
    let mut left = scoped_tables(tenant, schema).await?;
    let mut tx = tenant.begin().await?;
    let mut deleted = 0;
    // ponytail: retry in passes instead of sorting by foreign keys; n tables
    // need at most n passes. Sort topologically if that ever gets slow.
    for _ in 0..=left.len() {
        let mut blocked = Vec::new();
        for table in left {
            sqlx::query("SAVEPOINT shared_purge").execute(&mut *tx).await?;
            let sql = format!("DELETE FROM {}.{}", q(schema), q(&table));
            match crate::sql::audited::query(sql.clone()).execute(&mut *tx).await {
                Ok(done) => {
                    deleted += done.rows_affected();
                    sqlx::query("RELEASE SAVEPOINT shared_purge")
                        .execute(&mut *tx)
                        .await?;
                }
                Err(e) if is_fk_violation(&e) => {
                    sqlx::query("ROLLBACK TO SAVEPOINT shared_purge")
                        .execute(&mut *tx)
                        .await?;
                    blocked.push(table);
                }
                Err(e) => return Err(e.into()),
            }
        }
        if blocked.is_empty() {
            tx.commit().await?;
            return Ok(deleted);
        }
        left = blocked;
    }
    Err(TenancyError::Validation(format!(
        "rows in {} are still referenced from rows of another tenant",
        left.join(", ")
    )))
}

fn is_fk_violation(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .and_then(|d| d.code())
        .is_some_and(|c| c == "23503")
}

/// The org's id, which is its tenant id in shared mode.
pub(crate) fn tenant_id(org: &crate::core::tenant::Org) -> Result<i64, TenancyError> {
    org.id
        .get()
        .copied()
        .ok_or_else(|| TenancyError::Validation(format!("org `{}` has no id yet", org.slug)))
}
