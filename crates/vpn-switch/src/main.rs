mod output;
mod vpn_ops;

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use output::{print_error, print_json, print_ok_table, OutputFormat};
use vpn_switch_core::config::{Entry, EntryType};
use vpn_switch_core::import_export::{ExportFormat, ExportScope, MergeMode};
use vpn_switch_core::types::SyncSource;
use vpn_switch_core::Service;

#[derive(Debug, Parser)]
#[command(
    name = "vpn-switch",
    about = "Local multi-VPN manager",
    long_about = "Local multi-VPN manager (NetworkManager + Cisco AnyConnect) with selective routing.\n\n\
For AI/agent playbooks (add VPN, secrets, routes), see AGENTS.md in the repository root.\n\
Prefer --format json for machine-readable output.",
    version
)]
struct Cli {
    /// Override config path (default: ~/.config/vpn-switch/config.yaml)
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// table|json for CLI output; for `export` also accepts yaml|json|text (content format)
    #[arg(long, global = true, default_value = "table", value_parser = parse_format_arg)]
    format: FormatArg,

    #[arg(long, global = true)]
    verbose: bool,

    #[arg(long, global = true, default_value_t = false)]
    dry_run: bool,

    #[command(subcommand)]
    command: Commands,
}

/// Unified `--format` so export content format does not clash with global output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FormatArg {
    Table,
    Json,
    Yaml,
    Text,
}

fn parse_format_arg(s: &str) -> Result<FormatArg, String> {
    match s.to_ascii_lowercase().as_str() {
        "table" => Ok(FormatArg::Table),
        "json" => Ok(FormatArg::Json),
        "yaml" | "yml" => Ok(FormatArg::Yaml),
        "text" | "txt" => Ok(FormatArg::Text),
        other => Err(format!(
            "invalid --format '{other}', expected table|json|yaml|text"
        )),
    }
}

impl FormatArg {
    fn output(self) -> OutputFormat {
        match self {
            FormatArg::Json => OutputFormat::Json,
            // yaml/text are export content formats; human output stays table
            FormatArg::Table | FormatArg::Yaml | FormatArg::Text => OutputFormat::Table,
        }
    }

    fn export(self) -> ExportFormat {
        match self {
            FormatArg::Json => ExportFormat::Json,
            FormatArg::Text => ExportFormat::Text,
            // default `table` and explicit `yaml` → yaml document
            FormatArg::Table | FormatArg::Yaml => ExportFormat::Yaml,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Manage VPN profiles (list, connect, add, set, secrets)
    Vpn {
        #[command(subcommand)]
        action: VpnCmd,
    },
    /// Manage route groups under a VPN
    Group {
        #[command(subcommand)]
        action: GroupCmd,
    },
    /// Manage ip/cidr/domain entries in a group
    Entry {
        #[command(subcommand)]
        action: EntryCmd,
    },
    /// Preview / apply / clear selective policy routes
    Routes {
        #[command(subcommand)]
        action: RoutesCmd,
    },
    /// Run environment and privilege diagnostics
    Doctor,
    /// Show or validate config path
    Config {
        #[command(subcommand)]
        action: ConfigCmd,
    },
    /// Export config or a VPN/group subset
    Export {
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        #[arg(long)]
        vpn: Option<String>,
        #[arg(long)]
        group: Option<String>,
    },
    /// Import YAML/text into config
    Import {
        #[arg(short = 'i', long)]
        input: PathBuf,
        #[arg(long)]
        vpn: Option<String>,
        #[arg(long)]
        group: Option<String>,
        #[arg(long, group = "merge_mode")]
        merge: bool,
        #[arg(long, group = "merge_mode")]
        replace: bool,
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        allow_script_change: bool,
    },
    /// Launch vpn-switch-gui
    Gui,
}

#[derive(Debug, Subcommand)]
enum VpnCmd {
    /// List configured VPNs and live status
    List,
    /// Show connection status (optionally watch)
    Status {
        #[arg(long, help = "Poll status every 2s")]
        watch: bool,
    },
    /// Connect a VPN by id
    Up { id: String },
    /// Disconnect a VPN by id
    Down { id: String },
    /// Discover system VPNs and add disabled drafts to config
    Sync {
        #[arg(long, value_enum, default_value_t = SyncSourceArg::All)]
        source: SyncSourceArg,
    },
    /// Add a VPN profile to config.yaml
    Add {
        #[arg(long)]
        id: String,
        #[arg(long)]
        name: String,
        #[arg(long, value_parser = vpn_ops::parse_source, help = "networkmanager|cisco_anyconnect")]
        source: vpn_switch_core::config::Source,
        #[arg(long, help = "NetworkManager connection name")]
        nm_connection: Option<String>,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        vpn_bin: Option<String>,
        #[arg(long, help = "Optional external AnyConnect script; empty = built-in")]
        script: Option<String>,
        #[arg(long, help = "Write password to secrets/<id>, never YAML")]
        password: Option<String>,
        #[arg(long, default_value_t = false, help = "GUI auto-reconnect seed flag")]
        keep_connected: bool,
        #[arg(long, default_value_t = false, help = "Set enabled=false in config")]
        disabled: bool,
        #[arg(long, help = "routing_table id; default = next free")]
        table: Option<u32>,
    },
    /// Update VPN meta fields (omit a flag to leave unchanged)
    Set {
        id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, value_parser = vpn_ops::parse_bool_flag)]
        enabled: Option<bool>,
        #[arg(long, value_parser = vpn_ops::parse_bool_flag, help = "GUI keep-alive flag")]
        keep_connected: Option<bool>,
        #[arg(long, value_parser = vpn_ops::parse_underlay, help = "auto|lan|wifi")]
        underlay: Option<vpn_switch_core::config::UnderlayPref>,
        #[arg(long)]
        routing_table: Option<u32>,
        #[arg(long)]
        nm_connection: Option<String>,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        vpn_bin: Option<String>,
        #[arg(long)]
        script: Option<String>,
        #[arg(long, default_value_t = false)]
        allow_script_change: bool,
        #[arg(long, help = "Update secrets password (non-empty)")]
        password: Option<String>,
    },
    /// Manage AnyConnect secrets file (not YAML)
    Secrets {
        #[command(subcommand)]
        action: VpnSecretsCmd,
    },
}

#[derive(Debug, Subcommand)]
enum VpnSecretsCmd {
    /// Create/update secrets/<id> (merges with existing)
    Set {
        id: String,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        password: Option<String>,
    },
    /// Import ~/.config/anyconnect/credentials into secrets/<id>
    ImportLegacy {
        id: String,
        #[arg(long, help = "Override legacy credentials path")]
        from: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SyncSourceArg {
    Networkmanager,
    CiscoAnyconnect,
    All,
}

impl From<SyncSourceArg> for SyncSource {
    fn from(value: SyncSourceArg) -> Self {
        match value {
            SyncSourceArg::Networkmanager => SyncSource::NetworkManager,
            SyncSourceArg::CiscoAnyconnect => SyncSource::CiscoAnyconnect,
            SyncSourceArg::All => SyncSource::All,
        }
    }
}

#[derive(Debug, Subcommand)]
enum GroupCmd {
    /// List groups for a VPN
    List { vpn_id: String },
    /// Add an empty group
    Add {
        vpn_id: String,
        group_id: String,
        #[arg(long)]
        name: Option<String>,
    },
    /// Remove a group
    Rm {
        vpn_id: String,
        group_id: String,
    },
    /// Enable a group in routing plans
    Enable {
        vpn_id: String,
        group_id: String,
    },
    /// Disable a group in routing plans
    Disable {
        vpn_id: String,
        group_id: String,
    },
    /// Rename a group display name
    Rename {
        vpn_id: String,
        group_id: String,
        #[arg(long)]
        name: String,
    },
}

#[derive(Debug, Subcommand)]
enum EntryCmd {
    /// List entries (optionally filter by group)
    List {
        vpn_id: String,
        #[arg(long)]
        group: Option<String>,
    },
    /// Add exactly one of --ip / --cidr / --domain
    Add {
        vpn_id: String,
        #[arg(long)]
        group: String,
        #[arg(long)]
        ip: Option<String>,
        #[arg(long)]
        cidr: Option<String>,
        #[arg(long)]
        domain: Option<String>,
        #[arg(long)]
        comment: Option<String>,
    },
    /// Remove exactly one of --ip / --cidr / --domain
    Rm {
        vpn_id: String,
        #[arg(long)]
        group: String,
        #[arg(long)]
        ip: Option<String>,
        #[arg(long)]
        cidr: Option<String>,
        #[arg(long)]
        domain: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum RoutesCmd {
    /// Show planned route commands without applying
    Preview {
        #[arg(long)]
        vpn: Option<String>,
    },
    /// Apply selective policy routes (honors --dry-run)
    Apply {
        #[arg(long)]
        vpn: Option<String>,
    },
    /// Show live policy routes
    Show {
        #[arg(long)]
        vpn: Option<String>,
    },
    /// Re-resolve domains and re-apply routes
    Refresh {
        #[arg(long)]
        vpn: Option<String>,
    },
    /// Clear policy routes for a VPN (or all)
    Clear {
        #[arg(long)]
        vpn: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigCmd {
    /// Print config file path
    Path,
    /// Validate config.yaml
    Validate,
}

fn default_config_path() -> PathBuf {
    dirs_next_home()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".config/vpn-switch/config.yaml")
}

fn dirs_next_home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

fn main() {
    let cli = Cli::parse();
    if cli.verbose {
        let _ = tracing_subscriber::fmt()
            .with_env_filter("debug")
            .with_writer(std::io::stderr)
            .try_init();
    }

    let code = run(cli);
    std::process::exit(code);
}

fn run(cli: Cli) -> i32 {
    let format = cli.format.output();
    let config_path = cli.config.clone().unwrap_or_else(default_config_path);

    if matches!(cli.command, Commands::Gui) {
        let status = std::process::Command::new("vpn-switch-gui")
            .args(cli.config.iter().flat_map(|p| ["--config".into(), p.display().to_string()]))
            .status();
        return match status {
            Ok(s) => s.code().unwrap_or(1),
            Err(e) => {
                eprintln!(
                    "failed to launch vpn-switch-gui: {e} (build/install crates/vpn-switch-gui)"
                );
                1
            }
        };
    }

    let service = match Service::load(config_path) {
        Ok(s) => s,
        Err(e) => return print_error(format, &e),
    };

    let result = dispatch(&service, &cli);
    match result {
        Ok(Output::Json(v)) => {
            print_json(&v);
            0
        }
        Ok(Output::Text(s)) => {
            print_ok_table(&s);
            0
        }
        Ok(Output::Silent) => 0,
        Err(e) => print_error(format, &e),
    }
}

enum Output {
    Json(serde_json::Value),
    Text(String),
    Silent,
}

fn dispatch(
    service: &Service,
    cli: &Cli,
) -> Result<Output, vpn_switch_core::VpnSwitchError> {
    match &cli.command {
        Commands::Config { action } => match action {
            ConfigCmd::Path => {
                let path = service.config_path().display().to_string();
                if cli.format.output() == OutputFormat::Json {
                    Ok(Output::Json(serde_json::json!({ "path": path })))
                } else {
                    Ok(Output::Text(path))
                }
            }
            ConfigCmd::Validate => {
                service.validate_config()?;
                if cli.format.output() == OutputFormat::Json {
                    Ok(Output::Json(serde_json::json!({ "ok": true })))
                } else {
                    Ok(Output::Text("config ok".into()))
                }
            }
        },
        Commands::Doctor => {
            let report = service.doctor()?;
            Ok(Output::Json(serde_json::to_value(report).unwrap()))
        }
        Commands::Vpn { action } => match action {
            VpnCmd::List => {
                let list = service.vpn_list()?;
                Ok(Output::Json(serde_json::json!({ "vpns": list })))
            }
            VpnCmd::Status { watch } => {
                if *watch {
                    loop {
                        let list = service.vpn_status(None)?;
                        let value = serde_json::json!({ "vpns": list });
                        if cli.format.output() == OutputFormat::Json {
                            println!("{}", serde_json::to_string(&value).unwrap());
                        } else {
                            for v in &list {
                                println!(
                                    "{}\t{:?}\t{}",
                                    v.id,
                                    v.status,
                                    v.iface.as_deref().unwrap_or("-")
                                );
                            }
                            println!("---");
                        }
                        std::thread::sleep(std::time::Duration::from_secs(2));
                    }
                }
                let list = service.vpn_status(None)?;
                Ok(Output::Json(serde_json::json!({ "vpns": list })))
            }
            VpnCmd::Up { id } => {
                let status = service.vpn_up(id)?;
                Ok(Output::Json(serde_json::to_value(status).unwrap()))
            }
            VpnCmd::Down { id } => {
                let status = service.vpn_down(id)?;
                Ok(Output::Json(serde_json::to_value(status).unwrap()))
            }
            VpnCmd::Sync { source } => {
                let report = service.vpn_sync((*source).into())?;
                Ok(Output::Json(serde_json::to_value(report).unwrap()))
            }
            VpnCmd::Add {
                id,
                name,
                source,
                nm_connection,
                host,
                group,
                user,
                vpn_bin,
                script,
                password,
                keep_connected,
                disabled,
                table,
            } => {
                vpn_ops::add_vpn(
                    service,
                    id.clone(),
                    name.clone(),
                    *source,
                    nm_connection.clone(),
                    host.clone(),
                    group.clone(),
                    user.clone(),
                    vpn_bin.clone(),
                    script.clone(),
                    password.clone(),
                    *keep_connected,
                    !*disabled,
                    *table,
                )?;
                if cli.format.output() == OutputFormat::Json {
                    Ok(Output::Json(serde_json::json!({ "ok": true, "id": id })))
                } else {
                    Ok(Output::Text(format!("added vpn {id}")))
                }
            }
            VpnCmd::Set {
                id,
                name,
                enabled,
                keep_connected,
                underlay,
                routing_table,
                nm_connection,
                host,
                group,
                user,
                vpn_bin,
                script,
                allow_script_change,
                password,
            } => {
                vpn_ops::set_vpn(
                    service,
                    id,
                    name.clone(),
                    *enabled,
                    *keep_connected,
                    *underlay,
                    *routing_table,
                    nm_connection.clone(),
                    host.clone(),
                    group.clone(),
                    user.clone(),
                    vpn_bin.clone(),
                    script.clone(),
                    *allow_script_change,
                    password.clone(),
                )?;
                if cli.format.output() == OutputFormat::Json {
                    Ok(Output::Json(serde_json::json!({ "ok": true, "id": id })))
                } else {
                    Ok(Output::Text(format!("updated vpn {id}")))
                }
            }
            VpnCmd::Secrets { action } => match action {
                VpnSecretsCmd::Set {
                    id,
                    host,
                    group,
                    user,
                    password,
                } => {
                    vpn_ops::secrets_set(
                        service,
                        id,
                        host.clone(),
                        group.clone(),
                        user.clone(),
                        password.clone(),
                    )?;
                    if cli.format.output() == OutputFormat::Json {
                        Ok(Output::Json(serde_json::json!({ "ok": true, "id": id })))
                    } else {
                        Ok(Output::Text(format!("secrets updated for {id}")))
                    }
                }
                VpnSecretsCmd::ImportLegacy { id, from } => {
                    let secrets = vpn_ops::secrets_import_legacy(service, id, from.clone())?;
                    Ok(Output::Json(serde_json::json!({
                        "ok": true,
                        "id": id,
                        "host": secrets.host,
                        "group": secrets.group,
                        "user": secrets.user,
                        "password_set": secrets.password.as_ref().map(|p| !p.is_empty()).unwrap_or(false),
                    })))
                }
            },
        },
        Commands::Group { action } => match action {
            GroupCmd::List { vpn_id } => {
                let groups = service.group_list(vpn_id)?;
                Ok(Output::Json(serde_json::to_value(groups).unwrap()))
            }
            GroupCmd::Add {
                vpn_id,
                group_id,
                name,
            } => {
                service.group_add(vpn_id, group_id, name.as_deref())?;
                Ok(Output::Silent)
            }
            GroupCmd::Rm { vpn_id, group_id } => {
                service.group_remove(vpn_id, group_id)?;
                Ok(Output::Silent)
            }
            GroupCmd::Enable { vpn_id, group_id } => {
                service.group_set_enabled(vpn_id, group_id, true)?;
                Ok(Output::Silent)
            }
            GroupCmd::Disable { vpn_id, group_id } => {
                service.group_set_enabled(vpn_id, group_id, false)?;
                Ok(Output::Silent)
            }
            GroupCmd::Rename {
                vpn_id,
                group_id,
                name,
            } => {
                service.group_rename(vpn_id, group_id, name)?;
                Ok(Output::Silent)
            }
        },
        Commands::Entry { action } => match action {
            EntryCmd::List { vpn_id, group } => {
                let entries = service.entry_list(vpn_id, group.as_deref())?;
                Ok(Output::Json(serde_json::to_value(entries).unwrap()))
            }
            EntryCmd::Add {
                vpn_id,
                group,
                ip,
                cidr,
                domain,
                comment,
            } => {
                let entry = build_entry(ip, cidr, domain, comment)?;
                service.entry_add(vpn_id, group, entry)?;
                Ok(Output::Silent)
            }
            EntryCmd::Rm {
                vpn_id,
                group,
                ip,
                cidr,
                domain,
            } => {
                let (ty, value) = entry_key(ip, cidr, domain)?;
                service.entry_remove(vpn_id, group, ty, &value)?;
                Ok(Output::Silent)
            }
        },
        Commands::Routes { action } => match action {
            RoutesCmd::Preview { vpn } => {
                let plan = service.routes_preview(vpn.as_deref())?;
                Ok(Output::Json(serde_json::to_value(plan).unwrap()))
            }
            RoutesCmd::Apply { vpn } => {
                let report = service.routes_apply(vpn.as_deref(), cli.dry_run)?;
                Ok(Output::Json(serde_json::to_value(report).unwrap()))
            }
            RoutesCmd::Show { vpn } => {
                let live = service.routes_show(vpn.as_deref())?;
                Ok(Output::Json(live))
            }
            RoutesCmd::Refresh { vpn } => {
                let report = service.routes_refresh(vpn.as_deref())?;
                Ok(Output::Json(serde_json::to_value(report).unwrap()))
            }
            RoutesCmd::Clear { vpn } => {
                let report = service.routes_clear(vpn.as_deref())?;
                Ok(Output::Json(serde_json::to_value(report).unwrap()))
            }
        },
        Commands::Export {
            output,
            vpn,
            group,
        } => {
            let scope = match (vpn.as_deref(), group.as_deref()) {
                (None, None) => ExportScope::Full,
                (Some(_), None) => ExportScope::Vpn,
                (Some(_), Some(_)) => ExportScope::Group,
                (None, Some(_)) => {
                    return Err(vpn_switch_core::VpnSwitchError::validation(
                        "--group requires --vpn",
                    ));
                }
            };
            let exp_fmt = cli.format.export();
            let body = service.export(scope, vpn.as_deref(), group.as_deref(), exp_fmt)?;
            if let Some(path) = output {
                std::fs::write(path, &body).map_err(|e| {
                    vpn_switch_core::VpnSwitchError::new(
                        vpn_switch_core::ErrorKind::Generic,
                        format!("write export: {e}"),
                    )
                })?;
                Ok(Output::Silent)
            } else if exp_fmt == ExportFormat::Json {
                print!("{body}");
                if !body.ends_with('\n') {
                    println!();
                }
                Ok(Output::Silent)
            } else {
                Ok(Output::Text(body))
            }
        }
        Commands::Import {
            input,
            vpn,
            group,
            merge,
            replace,
            strict,
            allow_script_change,
        } => {
            let mode = if *replace {
                MergeMode::Replace
            } else if *merge || (!merge && !replace) {
                MergeMode::Merge
            } else {
                MergeMode::Merge
            };
            let data = std::fs::read_to_string(input).map_err(|e| {
                vpn_switch_core::VpnSwitchError::new(
                    vpn_switch_core::ErrorKind::Generic,
                    format!("read import {}: {e}", input.display()),
                )
            })?;
            let report = service.import(
                &data,
                vpn.as_deref(),
                group.as_deref(),
                mode,
                *strict,
                *allow_script_change,
            )?;
            Ok(Output::Json(serde_json::to_value(report).unwrap()))
        }
        Commands::Gui => unreachable!(),
    }
}

fn build_entry(
    ip: &Option<String>,
    cidr: &Option<String>,
    domain: &Option<String>,
    comment: &Option<String>,
) -> Result<Entry, vpn_switch_core::VpnSwitchError> {
    let (entry_type, value) = entry_key(ip, cidr, domain)?;
    Ok(Entry {
        entry_type,
        value,
        comment: comment.clone(),
    })
}

fn entry_key(
    ip: &Option<String>,
    cidr: &Option<String>,
    domain: &Option<String>,
) -> Result<(EntryType, String), vpn_switch_core::VpnSwitchError> {
    match (ip, cidr, domain) {
        (Some(v), None, None) => Ok((EntryType::Ip, v.clone())),
        (None, Some(v), None) => Ok((EntryType::Cidr, v.clone())),
        (None, None, Some(v)) => Ok((EntryType::Domain, v.clone())),
        _ => Err(vpn_switch_core::VpnSwitchError::validation(
            "exactly one of --ip, --cidr, --domain is required",
        )),
    }
}
