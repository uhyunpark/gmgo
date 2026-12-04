//! Changing projects: the app's alone. These are not requests, so the
//! socket (agents, terminals) can't reach them; agents may only add a
//! secret to a project by name ([`gmgo_core::annotate`]).

use gmgo_core::audit::AuditEvent;
use gmgo_core::bindings::shown_folder;
use gmgo_core::projects::ProjectView;
use gmgo_core::Result;

use crate::approval::Requester;
use crate::state::Daemon;

impl Daemon {
    pub fn projects(&self) -> Vec<ProjectView> {
        self.vault().list_projects()
    }

    fn audit_project(&self, action: &str, detail: String) {
        self.audit(
            AuditEvent::new(action, "ok")
                .actor(Requester::Gui.label())
                .detail(detail),
        );
    }

    pub fn rename_project(&self, name: &str, to: &str) -> Result<String> {
        let new = self.vault_mut().rename_project(name, to)?;
        self.audit_project("project.rename", format!("{name} is now {new}"));
        Ok(new)
    }

    pub fn delete_project(&self, name: &str) -> Result<()> {
        self.vault_mut().delete_project(name)?;
        self.audit_project("project.delete", name.to_string());
        Ok(())
    }

    pub fn add_project_folder(&self, name: &str, folder: &str) -> Result<String> {
        let name = self.vault_mut().add_project_folder(name, folder)?;
        let shown = shown_folder(folder, self.config.home.as_deref());
        self.audit_project("project.folder", format!("{name} lives in {shown}"));
        Ok(name)
    }

    pub fn remove_project_folder(&self, name: &str, folder: &str) -> Result<()> {
        self.vault_mut().remove_project_folder(name, folder)?;
        let shown = shown_folder(folder, self.config.home.as_deref());
        self.audit_project(
            "project.folder",
            format!("{name} no longer lives in {shown}"),
        );
        Ok(())
    }

    pub fn move_project_folder(&self, name: &str, from: &str, to: &str) -> Result<()> {
        self.vault_mut().move_project_folder(name, from, to)?;
        let h = self.config.home.as_deref();
        self.audit_project(
            "project.folder",
            format!(
                "{name} moved from {} to {}",
                shown_folder(from, h),
                shown_folder(to, h)
            ),
        );
        Ok(())
    }
}
