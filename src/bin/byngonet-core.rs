use std::path::PathBuf;

use byngonet::core_server::CoreServer;
use byngonet::core_service::SameUidCoreAuthorizer;

fn main() {
    let mut args = std::env::args().skip(1);
    let mut socket_path: Option<PathBuf> = None;
    let mut allowed_uid: Option<u32> = None;

    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--socket" => {
                socket_path = args.next().map(PathBuf::from);
            }
            "--allowed-uid" => {
                allowed_uid = args.next().and_then(|value| value.parse().ok());
            }
            "--help" | "-h" => {
                println!("Usage: byngonet-core --socket PATH --allowed-uid UID");
                return;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    let Some(socket_path) = socket_path else {
        eprintln!("Missing required argument: --socket PATH");
        std::process::exit(2);
    };

    let Some(allowed_uid) = allowed_uid else {
        eprintln!("Missing or invalid argument: --allowed-uid UID");
        std::process::exit(2);
    };

    let authorizer = SameUidCoreAuthorizer::new(allowed_uid);

    match CoreServer::bind(&socket_path, authorizer) {
        Ok(server) => {
            if let Err(error) = server.run() {
                eprintln!("byngonet-core server failed: {error}");
                std::process::exit(1);
            }
        }
        Err(error) => {
            eprintln!("Could not start byngonet-core: {error}");
            std::process::exit(1);
        }
    }
}
