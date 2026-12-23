//! Shared VCS core (`wot_vcs`): the §7 / §21.2 Version Control Server API over any
//! [`wot_store::StoreBackend`], plus `sync_pull` / `sync_push` / `bundle_import` (§8.1, §22.2 item 3).

pub mod api;
pub mod forge;
pub mod sync;
pub mod traits;

pub use api::*;
pub use forge::*;
pub use sync::*;
pub use traits::*;
