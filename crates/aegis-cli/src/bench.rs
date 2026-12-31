//! Live HTTP streaming throughput and TTFT benchmark runner (`aegis-gw bench`).

use std::sync::Arc;
use std::time::{Duration, Instant};

use aegis_proxy::sse_parser::SseStreamInspector;
use anyhow::Result;
use futures_util::StreamExt;
use serde_json::json;

struct BenchResult {
    ttft_ms: u64,
    total_ms: u64,
    completion_tokens: u64,
    reasoning_tokens: u64,
    decode_tok_s: f64,
}

pub(crate) async fn run_bench(
    target: String,
    direct: Option<String>,
    model: String,
    requests: usize,
    concurrency: usize,
    max_tokens: u32,
) -> Result<()> {
    if let Some(ref direct_url) = direct {
        println!("=== Benchmark DIRECT ({direct_url}) ===");
        let direct_stats =
            execute_bench_suite(direct_url, &model, requests, concurrency, max_tokens).await?;
        print_bench_summary("DIRECT", &direct_stats);
        println!();
    }

    println!("=== Benchmark AEGIS-GW ({target}) ===");
    let gw_stats = execute_bench_suite(&target, &model, requests, concurrency, max_tokens).await?;
    print_bench_summary("AEGIS-GW", &gw_stats);
    Ok(())
}

async fn execute_bench_suite(
    base_url: &str,
    model: &str,
    requests: usize,
    concurrency: usize,
    max_tokens: u32,
) -> Result<(Vec<BenchResult>, Duration)> {
    let client = reqwest::Client::builder().tcp_nodelay(true).build()?;
    let sem = Arc::new(tokio::sync::Semaphore::new(concurrency.max(1)));
    let url = format!("{}/v1/chat/completions", base_url.trim_end_matches('/'));
    let suite_start = Instant::now();

    let mut handles = Vec::with_capacity(requests);
    for i in 0..requests {
        let permit = Arc::clone(&sem).acquire_owned().await?;
        let client = client.clone();
        let url = url.clone();
        let model = model.to_string();
        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let payload = json!({
                "model": model,
                "stream": true,
                "stream_options": { "include_usage": true },
                "max_tokens": max_tokens,
                "messages": [
                    {
                        "role": "user",
                        "content": format!("Request #{i}: Write a concise Rust function that validates an IPv4 address without regex.")
                    }
                ]
            });

            let start = Instant::now();
            let resp = client.post(&url).json(&payload).send().await?;
            let status = resp.status();
            if !status.is_success() {
                let text = resp.text().await.unwrap_or_default();
                anyhow::bail!("HTTP {status}: {text}");
            }

            let mut inspector = SseStreamInspector::default();
            let mut first_tok: Option<Instant> = None;
            let mut stream = resp.bytes_stream();
            while let Some(chunk) = stream.next().await {
                let bytes = chunk?;
                inspector.feed(&bytes);
                if inspector.saw_first_token && first_tok.is_none() {
                    first_tok = Some(Instant::now());
                }
            }
            inspector.finish();

            let total_ms = start.elapsed().as_millis() as u64;
            let ttft_ms = first_tok
                .map(|t| t.duration_since(start).as_millis() as u64)
                .unwrap_or(total_ms);
            let (_pt, ct, rt, _ot) = inspector.effective_counts();
            let decode_secs = first_tok.map(|t| t.elapsed().as_secs_f64()).unwrap_or(0.0);
            let decode_tok_s = if decode_secs > 0.001 && ct > 1 {
                (ct - 1) as f64 / decode_secs
            } else {
                0.0
            };

            Ok::<BenchResult, anyhow::Error>(BenchResult {
                ttft_ms,
                total_ms,
                completion_tokens: ct,
                reasoning_tokens: rt,
                decode_tok_s,
            })
        }));
    }

    let mut results = Vec::with_capacity(requests);
    for h in handles {
        results.push(h.await??);
    }
    Ok((results, suite_start.elapsed()))
}

fn print_bench_summary(label: &str, (results, wall): &(Vec<BenchResult>, Duration)) {
    if results.is_empty() {
        return;
    }
    let mut ttfts: Vec<u64> = results.iter().map(|r| r.ttft_ms).collect();
    ttfts.sort_unstable();
    let p50_ttft = ttfts[ttfts.len() / 2];
    let p95_ttft = ttfts[((ttfts.len() - 1) as f64 * 0.95).round() as usize];

    let avg_decode: f64 =
        results.iter().map(|r| r.decode_tok_s).sum::<f64>() / results.len() as f64;
    let avg_total_ms: u64 =
        results.iter().map(|r| r.total_ms).sum::<u64>() / results.len() as u64;
    let total_comp: u64 = results.iter().map(|r| r.completion_tokens).sum();
    let total_think: u64 = results.iter().map(|r| r.reasoning_tokens).sum();
    let agg_tok_s = if wall.as_secs_f64() > 0.0 {
        total_comp as f64 / wall.as_secs_f64()
    } else {
        0.0
    };

    println!(
        "[{label}] n={} | wall={:.2}s | avg_req={}ms | TTFT p50={}ms p95={}ms | decode_avg={:.1} tok/s | agg={:.1} tok/s | tokens={} (think={})",
        results.len(),
        wall.as_secs_f64(),
        avg_total_ms,
        p50_ttft,
        p95_ttft,
        avg_decode,
        agg_tok_s,
        total_comp,
        total_think
    );
}
