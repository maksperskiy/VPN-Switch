use super::*;

impl Service {
    pub fn export(
        &self,
        scope: ExportScope,
        vpn_id: Option<&str>,
        group_id: Option<&str>,
        format: ExportFormat,
    ) -> VpnSwitchResult<String> {
        let guard = self.lock()?;
        export_config(&guard.config, scope, vpn_id, group_id, format)
    }

    pub fn import(
        &self,
        data: &str,
        vpn_id: Option<&str>,
        group_id: Option<&str>,
        mode: MergeMode,
        strict: bool,
        allow_script_change: bool,
    ) -> VpnSwitchResult<ImportReport> {
        let mut guard = self.lock()?;
        let report = import_into_config(
            &mut guard.config,
            data,
            ImportOptions {
                vpn_id,
                group_id,
                mode,
                strict,
                allow_script_change,
                config_path: &self.config_path,
            },
        )?;
        validate_config(&guard.config)?;
        self.persist(&guard)?;
        Ok(report)
    }

    pub fn import_group_entries(
        &self,
        vpn: &str,
        group: &str,
        entries: &[Entry],
        mode: MergeMode,
        strict: bool,
    ) -> VpnSwitchResult<ImportReport> {
        let mut guard = self.lock()?;
        let g = find_group_mut(&mut guard.config, vpn, group)?;
        let report = merge_group_entries(g, entries, mode, strict)?;
        self.persist(&guard)?;
        Ok(report)
    }
}
