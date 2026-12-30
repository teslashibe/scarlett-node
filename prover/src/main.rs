#![cfg_attr(test, allow(clippy::single_range_in_vec_init, clippy::type_complexity, clippy::too_many_arguments))]

#[cfg(unix)]
mod body;
mod byte_zk;
mod control;
mod ct;
mod ct_logs;
mod diagnostics;
mod dial;
mod redditpolicy;
mod relay;
mod serve;
#[cfg(unix)]
mod verifier;
#[cfg(unix)]
mod verifier_attest;
#[cfg(unix)]
mod verifier_events;
#[cfg(unix)]
mod verifier_store;
mod webpolicy;
mod xpolicy;

use anyhow::{Result, bail};
use tokio::io::AsyncReadExt;

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["relay-x"] => {
            let mut input = Vec::new();
            tokio::io::stdin().take(1 << 20).read_to_end(&mut input).await?;
            let summary = relay::node::run(serde_json::from_slice(&input)?).await?;
            println!("{}", serde_json::to_string(&summary)?);
            Ok(())
        }
        ["relay-reddit"] => {
            let mut input = Vec::new();
            tokio::io::stdin().take(1 << 20).read_to_end(&mut input).await?;
            let summary = relay::node::run_reddit(serde_json::from_slice(&input)?).await?;
            println!("{}", serde_json::to_string(&summary)?);
            Ok(())
        }
        ["relay-web"] => {
            match relay::node::relay_web(&mut tokio::io::BufReader::new(tokio::io::stdin())).await {
                Ok(relay::node::RelayWeb::Hop(summary)) => {
                    println!("{}", serde_json::to_string(&summary)?);
                    Ok(())
                }
                Ok(relay::node::RelayWeb::Aborted(aborted)) => {
                    println!("{}", serde_json::to_string(&aborted)?);
                    Ok(())
                }
                Err(failure) => {
                    eprintln!("SCARLETT_WEB_ERROR={}\nError: {}", failure.class, relay::node::loggable_cause(&failure.error));
                    std::process::exit(1);
                }
            }
        }
        ["serve"] => serve::run(tokio::io::stdin(), tokio::io::stdout()).await,
        #[cfg(unix)]
        ["verifier"] => verifier::run().await,
        #[cfg(not(unix))]
        ["verifier"] => bail!("this platform supports the proof client only"),
        _ => bail!("usage: scarlett-prover relay-x | relay-reddit | relay-web | serve | verifier"),
    }
}
