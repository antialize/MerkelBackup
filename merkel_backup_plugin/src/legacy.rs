//! The plugin API as it was before `rewrite_ent` was added, so that plugin libraries built
//! against it can still be loaded. abi_stable refuses to load a library with fewer methods
//! than expected, even if they have default implementations.
//!
//! Never change these definitions. Adding further methods to the current API requires another
//! copy like this one, and bumping the minor version of this crate stops old libraries from
//! loading.

use abi_stable::{
    StableAbi,
    library::RootModule,
    package_version_strings, sabi_trait,
    sabi_types::VersionStrings,
    std_types::{RBox, RCowStr, RStr, RString},
};

use crate::{BackupContextRef, ParsedEnt, ReadContextRef, Result};

#[sabi_trait]
pub trait Plugin {
    fn plugin(&self) -> RCowStr<'static>;
    fn name(&self) -> RCowStr<'static>;
    fn scan(&mut self, context: BackupContextRef) -> Result<()>;
    fn backup(&mut self, context: BackupContextRef) -> Result<()>;
    fn parse_ent<'a>(&mut self, ent_line: RStr<'a>) -> Result<ParsedEnt<'a>>;
    fn validate_ent(&mut self, ent_line: RStr, full: bool, context: ReadContextRef) -> Result<()>;
    fn ent_matches_pattern(&mut self, ent_line: RStr, pattern: RStr) -> Result<bool>;
    fn recover_ent(
        &mut self,
        ent_line: RStr,
        dest: RStr,
        dry: bool,
        preserve_owner: bool,
        context: ReadContextRef,
    ) -> Result<()>;
    fn hash_ent<'a>(&mut self, ent_line: RStr<'a>, context: ReadContextRef) -> Result<RString>;
}

pub type PluginBox = Plugin_TO<'static, RBox<()>>;

#[repr(C)]
#[derive(StableAbi)]
#[sabi(kind(Prefix(prefix_ref = PluginLib_Ref)))]
#[sabi(missing_field(panic))]
pub struct PluginLib {
    pub new_plugin: extern "C" fn(config: RStr) -> Result<PluginBox>,
}

impl RootModule for PluginLib_Ref {
    abi_stable::declare_root_module_statics! {PluginLib_Ref}

    const BASE_NAME: &'static str = "merkel_backup_plugin";
    const NAME: &'static str = "merkel_backup_plugin";
    const VERSION_STRINGS: VersionStrings = package_version_strings!();
}

/// Presents an old plugin through the current API, using the defaults for newer methods
struct Upgraded(PluginBox);

impl crate::Plugin for Upgraded {
    fn plugin(&self) -> RCowStr<'static> {
        self.0.plugin()
    }

    fn name(&self) -> RCowStr<'static> {
        self.0.name()
    }

    fn scan(&mut self, context: BackupContextRef) -> Result<()> {
        self.0.scan(context)
    }

    fn backup(&mut self, context: BackupContextRef) -> Result<()> {
        self.0.backup(context)
    }

    fn parse_ent<'a>(&mut self, ent_line: RStr<'a>) -> Result<ParsedEnt<'a>> {
        self.0.parse_ent(ent_line)
    }

    fn validate_ent(&mut self, ent_line: RStr, full: bool, context: ReadContextRef) -> Result<()> {
        self.0.validate_ent(ent_line, full, context)
    }

    fn ent_matches_pattern(&mut self, ent_line: RStr, pattern: RStr) -> Result<bool> {
        self.0.ent_matches_pattern(ent_line, pattern)
    }

    fn recover_ent(
        &mut self,
        ent_line: RStr,
        dest: RStr,
        dry: bool,
        preserve_owner: bool,
        context: ReadContextRef,
    ) -> Result<()> {
        self.0
            .recover_ent(ent_line, dest, dry, preserve_owner, context)
    }

    fn hash_ent<'a>(&mut self, ent_line: RStr<'a>, context: ReadContextRef) -> Result<RString> {
        self.0.hash_ent(ent_line, context)
    }
}

pub fn upgrade(plugin: PluginBox) -> crate::PluginBox {
    crate::Plugin_TO::from_value(Upgraded(plugin), abi_stable::sabi_trait::TD_Opaque)
}
