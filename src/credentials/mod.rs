//! Storage access for engines: credential vending and request signing.
//!
//! # Vending
//!
//! A [`StorageCredentialProvider`] exchanges the server's identity for a credential
//! that is short-lived, scoped to one table's prefix and no wider than the caller's
//! policy: STS `AssumeRole` with a session policy (AWS), a Credential Access Boundary
//! (GCS), or a user-delegation SAS (Azure).
//!
//! Passing a configured secret through is *not* vending. An `adls.account-key` would
//! give the whole storage account to whoever may read one table, so no code path here
//! can emit one.
//!
//! # Signing
//!
//! With a [`RequestSigner`] the engine holds nothing. Every object request is
//! authorized against the policy in force and signed on its own, so a revocation takes
//! effect on the next read, at one round trip per object.
//!
//! A deployment chooses what it offers; a client chooses with
//! `X-Iceberg-Access-Delegation`.

#[cfg(feature = "aws-credentials")]
pub mod aws;
#[cfg(feature = "azure-credentials")]
pub mod azure;
mod build;
#[cfg(feature = "gcp-credentials")]
mod gcs;
mod provider;
mod signer;

pub use build::{build_credential_provider, build_request_signer};
pub use provider::{
    NoopCredentialProvider, StorageCredential, StorageCredentialProvider, StorageCredentialRequest,
    StorageCredentialVendingError,
};
pub use signer::{
    HeaderMultiMap, NoopRequestSigner, RequestSigner, SignRequest, SignedRequest, SigningError,
};

#[cfg(feature = "remote-signing")]
pub use signer::AwsSigV4Signer;

#[cfg(feature = "aws-credentials")]
pub use aws::AwsStsCredentialProvider;

#[cfg(feature = "azure-credentials")]
pub use azure::{AzureConfig, AzureSasCredentialProvider};

#[cfg(feature = "gcp-credentials")]
pub use gcs::{GcsConfig, GcsCredentialProvider};
