use std::ffi::OsString;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().map(String::as_str).unwrap_or("");
    if matches!(command, "--version" | "-V") {
        println!("lokr {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if command == "--dry-run" {
        println!(
            "{{\"status\":\"ok\",\"version\":\"{}\",\"interactive\":false}}",
            env!("CARGO_PKG_VERSION")
        );
        return;
    }
    if command == "request" && args.get(1).map(String::as_str) == Some("--session") {
        let code = if lokr::session::wants_stdio(&args[1..]) {
            match lokr::session::Channel::adopt_stdio() {
                Some(channel) => lokr::session::run(channel),
                None => lokr::session::UNAVAILABLE,
            }
        } else {
            match lokr::session::parse_args(&args[1..]) {
                Ok((read, write)) => match lokr::session::Channel::adopt(read, write) {
                    Some(channel) => lokr::session::run(channel),
                    None => {
                        eprintln!("lokr: --session needs an open descriptor (default fd 3)");
                        lokr::session::UNAVAILABLE
                    }
                },
                Err(_) => {
                    eprintln!(
                        "usage: lokr request --session [--fd N | --fd READ,WRITE | --fd stdio]"
                    );
                    2
                }
            }
        };
        std::process::exit(code);
    }
    if command == "request" {
        let status = match lokr::request::Request::parse(args.into_iter().skip(1).collect()) {
            Ok(request) => lokr::request::execute(&request, &mut lokr::request_ui::SystemPrompt),
            Err(_) => lokr::request::Status::Failed,
        };
        println!("{}", status.as_str());
        std::process::exit(status.code());
    }
    let result = match command {
        "scan" => {
            let catalog = lokr::scan();
            println!("{}", lokr::to_json(&lokr::catalog_json(&catalog)));
            Ok(())
        }
        "list" => {
            let catalog = lokr::scan();
            let query = args.get(1).map(String::as_str);
            for entry in lokr::filter(&catalog, query) {
                println!("{}\t{}", entry.name, entry.location);
            }
            Ok(())
        }
        "mcp" => {
            let exe: OsString = lokr::NormalizedPath::current_exe()
                .map(Into::into)
                .unwrap_or_else(|_| "lokr".into());
            lokr::serve_stdio(&lokr::ServerOptions {
                daemon_command: vec![exe, "daemon".into()],
                ask_command: vec![
                    lokr::NormalizedPath::current_exe()
                        .map(Into::into)
                        .unwrap_or_else(|_| "lokr".into()),
                    "request".into(),
                ],
            })
        }
        "daemon" => lokr::run_daemon(),
        _ => {
            eprintln!("usage: lokr <scan|list [query]|mcp|daemon|request|--version|--dry-run>");
            std::process::exit(2);
        }
    };
    if let Err(error) = result {
        eprintln!("lokr: {error}");
        std::process::exit(1);
    }
}
