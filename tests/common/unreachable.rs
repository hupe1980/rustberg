//! A catalog whose metadata store cannot be reached.

use std::collections::HashMap;

use async_trait::async_trait;
use iceberg::spec::ViewMetadata;
use iceberg::table::Table;
use iceberg::{Namespace, NamespaceIdent, Result, TableCreation, TableIdent};
use rustberg::catalog::{
    Capabilities, CatalogStore, Page, PageRequest, StorageHealthStatus, TableCommit,
};

/// A [`CatalogStore`] whose every operation fails.
#[derive(Debug)]
pub struct UnreachableStore;

impl UnreachableStore {
    fn down<T>() -> Result<T> {
        Err(iceberg::Error::new(
            iceberg::ErrorKind::Unexpected,
            "the metadata store is unreachable",
        ))
    }
}

#[async_trait]
impl CatalogStore for UnreachableStore {
    async fn list_namespaces(
        &self,
        _: Option<&NamespaceIdent>,
        _: &PageRequest,
    ) -> Result<Page<Namespace>> {
        Self::down()
    }
    async fn create_namespace(
        &self,
        _: &NamespaceIdent,
        _: HashMap<String, String>,
    ) -> Result<Namespace> {
        Self::down()
    }
    async fn get_namespace(&self, _: &NamespaceIdent) -> Result<Namespace> {
        Self::down()
    }
    async fn namespace_exists(&self, _: &NamespaceIdent) -> Result<bool> {
        Self::down()
    }
    async fn update_namespace(
        &self,
        _: &NamespaceIdent,
        _: Vec<String>,
        _: HashMap<String, String>,
    ) -> Result<Vec<String>> {
        Self::down()
    }
    async fn drop_namespace(&self, _: &NamespaceIdent) -> Result<()> {
        Self::down()
    }
    async fn list_tables(&self, _: &NamespaceIdent, _: &PageRequest) -> Result<Page<TableIdent>> {
        Self::down()
    }
    async fn create_table(&self, _: &NamespaceIdent, _: TableCreation) -> Result<Table> {
        Self::down()
    }
    async fn stage_create_table(&self, _: &NamespaceIdent, _: TableCreation) -> Result<Table> {
        Self::down()
    }
    async fn load_table(&self, _: &TableIdent) -> Result<Table> {
        Self::down()
    }
    async fn metadata_pointer(&self, _: &TableIdent) -> Result<Option<String>> {
        Self::down()
    }
    async fn table_exists(&self, _: &TableIdent) -> Result<bool> {
        Self::down()
    }
    async fn register_table(&self, _: &TableIdent, _: String) -> Result<Table> {
        Self::down()
    }
    async fn commit_tables_atomic(&self, _: Vec<TableCommit>) -> Result<Vec<Table>> {
        Self::down()
    }
    async fn rename_table(&self, _: &TableIdent, _: &TableIdent) -> Result<()> {
        Self::down()
    }
    async fn drop_table(&self, _: &TableIdent) -> Result<()> {
        Self::down()
    }
    async fn purge_table(&self, _: &TableIdent) -> Result<()> {
        Self::down()
    }
    async fn list_views(&self, _: &NamespaceIdent, _: &PageRequest) -> Result<Page<TableIdent>> {
        Self::down()
    }
    async fn view_exists(&self, _: &TableIdent) -> Result<bool> {
        Self::down()
    }
    async fn load_view(&self, _: &TableIdent) -> Result<(String, ViewMetadata)> {
        Self::down()
    }
    async fn register_view(&self, _: &TableIdent, _: String) -> Result<(String, ViewMetadata)> {
        Self::down()
    }
    async fn create_view(&self, _: &TableIdent, _: ViewMetadata) -> Result<(String, ViewMetadata)> {
        Self::down()
    }
    async fn update_view(
        &self,
        _: &TableIdent,
        _: &str,
        _: ViewMetadata,
    ) -> Result<(String, ViewMetadata)> {
        Self::down()
    }
    async fn drop_view(&self, _: &TableIdent) -> Result<()> {
        Self::down()
    }
    async fn rename_view(&self, _: &TableIdent, _: &TableIdent) -> Result<()> {
        Self::down()
    }
    async fn warehouse_for(&self, _: &NamespaceIdent) -> Option<String> {
        None
    }
    fn namespace_prefix_for(&self, _: &NamespaceIdent) -> Option<String> {
        None
    }
    /// Everything, so a caller's refusal comes from the store being down rather
    /// than from a capability that was never the reason.
    fn capabilities_for(&self, _: Option<&NamespaceIdent>) -> Capabilities {
        Capabilities::full()
    }
    async fn storage_health_check(&self) -> Result<StorageHealthStatus> {
        Ok(StorageHealthStatus::unhealthy("unreachable", "test double"))
    }
}
