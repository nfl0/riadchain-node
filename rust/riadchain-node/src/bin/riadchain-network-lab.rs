use riadchain_node::private_chain::{
    demo, run_private_network_command,
    signatures::{Suite, benchmark},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    match arguments
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["demo"] => {
            for suite in [Suite::MlDsa44, Suite::MlDsa65] {
                println!("{}", serde_json::to_string(&demo(suite)?)?);
            }
        }
        ["bench", count] => {
            let samples: u32 = count.parse()?;
            for suite in [Suite::MlDsa44, Suite::MlDsa65] {
                let result = benchmark(suite, samples)?;
                let mean = |elapsed: std::time::Duration| {
                    elapsed.as_secs_f64() * 1000.0 / f64::from(samples)
                };
                println!(
                    "{}",
                    serde_json::json!({
                        "suite": suite.id(), "samples": result.samples,
                        "rawKeyBytes": suite.public_key_len(), "rawSignatureBytes": suite.signature_len(),
                        "meanKeygenMs": mean(result.key_generation), "meanSignMs": mean(result.signing),
                        "meanVerifyMs": mean(result.verification), "meanRejectMs": mean(result.rejection),
                    })
                );
            }
        }
        command => run_private_network_command(command)?,
    }
    Ok(())
}
