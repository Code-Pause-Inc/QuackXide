//! `enclave-check`: verify a deployment's enclave as the researcher's
//! browser does, seal research queries to it, and open its sealed results
//! (`platform_api::checker`).

use std::io::Read as _;

use zeroize::Zeroizing;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match platform_api::checker::client() {
        Ok(http) => match args.split_first() {
            Some((command, rest)) if command == "open-result" => open_result(rest, &http).await,
            _ => platform_api::checker::run(&args, &http).await,
        },
        Err(err) => Err(err),
    };
    match result {
        Ok(out) => println!("{out}"),
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    }
}

/// The response from stdin, since a result can be larger than an argument
/// may be, and the private key from the environment, never the command line.
async fn open_result(args: &[String], http: &reqwest::Client) -> Result<String, String> {
    let key = Zeroizing::new(
        std::env::var("ENCLAVE_CHECK_PRIVATE_KEY")
            .map_err(|_| "ENCLAVE_CHECK_PRIVATE_KEY is not set".to_owned())?,
    );
    let mut response = String::new();
    std::io::stdin()
        .read_to_string(&mut response)
        .map_err(|e| format!("response: {e}"))?;
    platform_api::checker::open_result(args, &response, &key, http).await
}
