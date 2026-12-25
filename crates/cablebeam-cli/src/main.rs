mod cli;
mod fs_browser;
mod server;

use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;

use crate::cli::{
    run_device_mode_cmd, run_doctor_cmd, run_receive, run_send, run_setup_gadget, run_setup_udev,
    Cli, Commands, UiArgs,
};

#[tokio::main]
async fn main() -> Result<()> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("cablebeam=info,cablebeam_transport=info,warn"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .init();

    let cli = Cli::parse();
    match cli.command {
        None => server::run_ui_server(UiArgs::default()).await,
        Some(Commands::Ui(args)) => server::run_ui_server(args).await,
        Some(Commands::Send(args)) => run_send(args).await,
        Some(Commands::Receive(args)) => run_receive(args).await,
        Some(Commands::Doctor(args)) => run_doctor_cmd(args).await,
        Some(Commands::SetupUdev) => {
            run_setup_udev();
            Ok(())
        }
        Some(Commands::SetupGadget(args)) => {
            run_setup_gadget(args);
            Ok(())
        }
        Some(Commands::DeviceMode(args)) => run_device_mode_cmd(args),
    }
}
