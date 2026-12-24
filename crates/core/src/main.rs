#![cfg(windows)]
fn main(){
    let args:Vec<String>=std::env::args().skip(1).collect();
    // Test CLI accepts synthetic loopback fixture ports only. No settings/firewall/app launch.
    if let Err(e)=proxy_manager_core::gateway::fixture_cli(&args){eprintln!("{e}");std::process::exit(1);}
}
