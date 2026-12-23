//! Prevent older SDKs from silently widening a narrowed TLS interception scope.
//!
//! The migration record protects the catalog without changing its tables or sandbox data.

use sea_orm_migration::{
    prelude::*,
    sea_orm::{ConnectionTrait, DatabaseBackend, Statement},
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const COLUMNS: [&str; 3] = ["config", "active_config", "caller_config_overrides"];

const SCOPE_POINTERS: [&str; 2] = [
    "/network/tls/intercept_scope",
    // Caller overrides nest the same settings under a patch.
    "/caller_config_overrides/network/tls/intercept_scope",
];

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Guard persisted TLS interception scopes against older catalog readers.
#[derive(DeriveMigrationName)]
pub struct Migration;

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        // Older catalog readers reject this unknown migration before decoding saved settings.
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let rows = manager
            .get_connection()
            .query_all_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT name, config, active_config, caller_config_overrides FROM sandbox",
            ))
            .await?;

        for row in rows {
            let name: String = row.try_get("", "name")?;
            for column in COLUMNS {
                if let Some(raw) = row.try_get::<Option<String>>("", column)? {
                    require_default_scope(&name, column, &raw)?;
                }
            }
        }

        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn require_default_scope(name: &str, column: &str, raw: &str) -> Result<(), DbErr> {
    let value: serde_json::Value = serde_json::from_str(raw).map_err(|error| {
        DbErr::Migration(format!(
            "tls_intercept_scope_downgrade_unrepresentable: sandbox '{name}' {column} is invalid JSON: {error}"
        ))
    })?;

    // Read raw JSON so future scopes cannot be dropped by deserialization; only an absent,
    // null, or explicit default scope is safe to discard.
    let narrowed = SCOPE_POINTERS
        .iter()
        .filter_map(|pointer| value.pointer(pointer))
        .any(|scope| !scope.is_null() && scope != "all");
    if narrowed {
        return Err(DbErr::Migration(format!(
            "tls_intercept_scope_downgrade_unrepresentable: sandbox '{name}' {column} narrows TLS interception, which an older SDK would discard; keep a compatible SDK or remove this sandbox before downgrading"
        )));
    }
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use microsandbox_types::{SandboxSpec, TlsConfig, TlsInterceptScope};
    use sea_orm_migration::sea_orm::{Database, DatabaseConnection};

    use super::*;
    use crate::{Migrator, MigratorTrait};

    fn config(scope: TlsInterceptScope) -> String {
        // SandboxConfig flattens this shared spec into its durable JSON.
        let mut spec = SandboxSpec::default();
        spec.network.tls = Some(TlsConfig {
            intercept_scope: scope,
            ..TlsConfig::default()
        });
        serde_json::to_string(&spec).unwrap()
    }

    async fn database(columns: [Option<&str>; 3]) -> DatabaseConnection {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        let count = Migrator::migrations()
            .iter()
            .position(|migration| migration.name() == Migration.name())
            .unwrap()
            + 1;
        Migrator::up(&db, Some(count as u32)).await.unwrap();
        db.execute_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT INTO sandbox (name, config, active_config, caller_config_overrides, status, ephemeral) VALUES ('scope-fixture', ?, ?, ?, 'Stopped', 0)",
            columns.map(Into::into),
        ))
        .await
        .unwrap();
        db
    }

    async fn is_applied(db: &DatabaseConnection) -> bool {
        Migrator::get_applied_migrations(db)
            .await
            .unwrap()
            .iter()
            .any(|migration| migration.name() == Migration.name())
    }

    #[tokio::test]
    async fn tls_intercept_scope_downgrade_refuses_lossy_or_invalid_configs() {
        let default = config(TlsInterceptScope::All);
        let narrowed = config(TlsInterceptScope::SecretHosts);
        let overrides = format!(r#"{{"caller_config_overrides":{narrowed}}}"#);
        let future = r#"{"network":{"tls":{"intercept_scope":"future-scope"}}}"#;
        for columns in [
            [Some(narrowed.as_str()), None, None],
            [Some(&default), Some(&narrowed), None],
            [Some(&default), None, Some(&overrides)],
            [Some(future), None, None],
            [Some("invalid JSON"), None, None],
        ] {
            let db = database(columns).await;

            let message = Migrator::down(&db, Some(1)).await.unwrap_err().to_string();

            assert!(
                message.contains("tls_intercept_scope_downgrade_unrepresentable")
                    && message.contains("scope-fixture"),
                "{message}"
            );
            assert!(is_applied(&db).await);
        }
    }

    #[tokio::test]
    async fn tls_intercept_scope_downgrade_and_reupgrade_accept_the_default_scope() {
        for raw in [
            config(TlsInterceptScope::All),
            "{}".into(),
            r#"{"network":{"tls":{"intercept_scope":"all"}}}"#.into(),
            r#"{"network":{"tls":{"intercept_scope":null}}}"#.into(),
        ] {
            let db = database([Some(raw.as_str()), Some(&raw), Some(&raw)]).await;

            Migrator::down(&db, Some(1)).await.unwrap();
            assert!(!is_applied(&db).await);

            Migrator::up(&db, Some(1)).await.unwrap();
            assert!(is_applied(&db).await);
        }
    }
}
