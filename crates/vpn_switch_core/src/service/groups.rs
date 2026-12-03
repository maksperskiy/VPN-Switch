use super::*;

impl Service {
    pub fn group_list(&self, vpn: &str) -> VpnSwitchResult<Vec<Group>> {
        let guard = self.lock()?;
        let v = find_vpn(&guard.config, vpn)?;
        Ok(v.groups.clone())
    }

    pub fn group_add(&self, vpn: &str, group_id: &str, name: Option<&str>) -> VpnSwitchResult<()> {
        let mut guard = self.lock()?;
        let v = find_vpn_mut(&mut guard.config, vpn)?;
        if v.groups.iter().any(|g| g.id == group_id) {
            return Err(VpnSwitchError::new(
                ErrorKind::AlreadyExists,
                format!("group '{group_id}' already exists"),
            )
            .with_vpn(vpn)
            .with_group(group_id));
        }
        v.groups.push(Group {
            id: group_id.to_string(),
            name: name.unwrap_or(group_id).to_string(),
            enabled: true,
            entries: vec![],
        });
        self.persist(&guard)?;
        Ok(())
    }

    pub fn group_remove(&self, vpn: &str, group_id: &str) -> VpnSwitchResult<()> {
        let mut guard = self.lock()?;
        let v = find_vpn_mut(&mut guard.config, vpn)?;
        let before = v.groups.len();
        v.groups.retain(|g| g.id != group_id);
        if v.groups.len() == before {
            return Err(VpnSwitchError::new(
                ErrorKind::NotFound,
                format!("group '{group_id}' not found"),
            )
            .with_vpn(vpn)
            .with_group(group_id));
        }
        self.persist(&guard)?;
        Ok(())
    }

    pub fn group_set_enabled(
        &self,
        vpn: &str,
        group_id: &str,
        enabled: bool,
    ) -> VpnSwitchResult<()> {
        let mut guard = self.lock()?;
        let g = find_group_mut(&mut guard.config, vpn, group_id)?;
        g.enabled = enabled;
        self.persist(&guard)?;
        Ok(())
    }

    pub fn group_rename(&self, vpn: &str, group_id: &str, name: &str) -> VpnSwitchResult<()> {
        if name.trim().is_empty() {
            return Err(VpnSwitchError::validation("group name must be non-empty"));
        }
        let mut guard = self.lock()?;
        let g = find_group_mut(&mut guard.config, vpn, group_id)?;
        g.name = name.to_string();
        self.persist(&guard)?;
        Ok(())
    }

    pub fn entry_list(&self, vpn: &str, group: Option<&str>) -> VpnSwitchResult<Vec<Entry>> {
        let guard = self.lock()?;
        let v = find_vpn(&guard.config, vpn)?;
        let mut out = Vec::new();
        for g in &v.groups {
            if group.map(|id| id == g.id).unwrap_or(true) {
                out.extend(g.entries.clone());
            }
        }
        if let Some(gid) = group {
            if !v.groups.iter().any(|g| g.id == gid) {
                return Err(VpnSwitchError::new(
                    ErrorKind::NotFound,
                    format!("group '{gid}' not found"),
                )
                .with_vpn(vpn)
                .with_group(gid));
            }
        }
        Ok(out)
    }

    pub fn entry_add(&self, vpn: &str, group: &str, entry: Entry) -> VpnSwitchResult<()> {
        validate_entry(&entry)?;
        let mut guard = self.lock()?;
        let g = find_group_mut(&mut guard.config, vpn, group)?;
        if g.entries.iter().any(|e| {
            e.entry_type == entry.entry_type
                && e.value == entry.value
                && e.app_match == entry.app_match
        }) {
            return Ok(());
        }
        g.entries.push(entry);
        self.persist(&guard)?;
        Ok(())
    }

    pub fn entry_remove(
        &self,
        vpn: &str,
        group: &str,
        entry_type: EntryType,
        value: &str,
    ) -> VpnSwitchResult<()> {
        let mut guard = self.lock()?;
        let g = find_group_mut(&mut guard.config, vpn, group)?;
        let before = g.entries.len();
        g.entries
            .retain(|e| !(e.entry_type == entry_type && e.value == value));
        if g.entries.len() == before {
            return Err(VpnSwitchError::new(
                ErrorKind::NotFound,
                format!("entry {entry_type:?}:{value} not found"),
            )
            .with_vpn(vpn)
            .with_group(group));
        }
        self.persist(&guard)?;
        Ok(())
    }
}
