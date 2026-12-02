use serde::Serialize;
use vpn_switch_core::VpnSwitchError;

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum OutputFormat {
    Table,
    Json,
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    kind: vpn_switch_core::ErrorKind,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vpn_id: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    group_id: &'a Option<String>,
}

pub fn print_json<T: Serialize>(value: &T) {
    match serde_json::to_string_pretty(value) {
        Ok(s) => println!("{s}"),
        Err(e) => eprintln!("failed to serialize json: {e}"),
    }
}

pub fn print_ok_table(message: &str) {
    println!("{message}");
}

pub fn print_error(format: OutputFormat, err: &VpnSwitchError) -> i32 {
    match format {
        OutputFormat::Json => {
            let envelope = ErrorEnvelope {
                error: ErrorBody {
                    kind: err.kind,
                    message: &err.message,
                    hint: &err.hint,
                    vpn_id: &err.vpn_id,
                    group_id: &err.group_id,
                },
            };
            print_json(&envelope);
        }
        OutputFormat::Table => {
            eprintln!("error[{:?}]: {}", err.kind, err.message);
            if let Some(hint) = &err.hint {
                eprintln!("hint: {hint}");
            }
        }
    }
    err.exit_code()
}
