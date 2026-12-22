use std::io;
use std::time::{Duration, Instant};

use aegis_telemetry::{GatewaySnapshot, RequestPhase};
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Sparkline, Table};

pub async fn run_tui(admin_url: String, refresh_ms: u64) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()?;
    let snapshot_url = format!("{}/_admin/snapshot", admin_url.trim_end_matches('/'));

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let res = tui_loop(&mut terminal, &client, &snapshot_url, refresh_ms).await;

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    res
}

async fn tui_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    client: &reqwest::Client,
    snapshot_url: &str,
    refresh_ms: u64,
) -> Result<()> {
    let mut latest: Option<GatewaySnapshot> = None;
    let mut last_err: Option<String> = None;
    let mut paused = false;
    let mut last_poll = Instant::now() - Duration::from_secs(10);
    let poll_interval = Duration::from_millis(refresh_ms.max(100));

    loop {
        if !paused && last_poll.elapsed() >= poll_interval {
            last_poll = Instant::now();
            match client.get(snapshot_url).send().await {
                Ok(resp) if resp.status().is_success() => match resp.json::<GatewaySnapshot>().await {
                    Ok(snap) => {
                        latest = Some(snap);
                        last_err = None;
                    }
                    Err(e) => last_err = Some(format!("JSON decode error: {e}")),
                },
                Ok(resp) => last_err = Some(format!("HTTP {}", resp.status())),
                Err(e) => last_err = Some(format!("Cannot reach {snapshot_url}: {e}")),
            }
        }

        terminal.draw(|f| draw_ui(f, latest.as_ref(), last_err.as_deref(), paused, snapshot_url))?;

        if event::poll(Duration::from_millis(60))?
            && let Event::Key(key) = event::read()?
            && key.kind == KeyEventKind::Press
        {
            match key.code {
                KeyCode::Char('q') | KeyCode::Esc => break,
                KeyCode::Char('p') => paused = !paused,
                _ => {}
            }
        }
    }

    Ok(())
}

fn draw_ui(
    f: &mut ratatui::Frame<'_>,
    snap: Option<&GatewaySnapshot>,
    last_err: Option<&str>,
    paused: bool,
    snapshot_url: &str,
) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(7),
            Constraint::Min(9),
            Constraint::Length(8),
            Constraint::Length(1),
        ])
        .split(f.area());

    let Some(s) = snap else {
        let msg = last_err.unwrap_or("Connecting to aegis-gw control plane...");
        let p = Paragraph::new(format!("Waiting for aegis-gw ({snapshot_url})\n\n{msg}"))
            .block(Block::default().title(" aegis-gw top ").borders(Borders::ALL))
            .style(Style::default().fg(Color::Yellow));
        f.render_widget(p, f.area());
        return;
    };

    render_header(f, chunks[0], s, last_err, paused);
    render_metrics_row(f, chunks[1], s);
    render_requests_table(f, chunks[2], s);
    render_events(f, chunks[3], s);

    let footer = Paragraph::new(Line::from(vec![
        Span::styled(" [q] ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Span::raw("Salir   "),
        Span::styled("[p] ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Span::raw(if paused { "Reanudar (PAUSADO)   " } else { "Pausar   " }),
        Span::styled(
            format!("Web UI: http://{}/_ui", s.admin_bind),
            Style::default().fg(Color::DarkGray),
        ),
    ]));
    f.render_widget(footer, chunks[4]);
}

fn render_header(
    f: &mut ratatui::Frame<'_>,
    area: Rect,
    s: &GatewaySnapshot,
    last_err: Option<&str>,
    paused: bool,
) {
    let status_span = if let Some(err) = last_err {
        Span::styled(format!(" ERR: {err} "), Style::default().fg(Color::Red))
    } else if paused {
        Span::styled(" PAUSED ", Style::default().fg(Color::Yellow))
    } else {
        Span::styled(" LIVE ", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD))
    };

    let line = Line::from(vec![
        Span::styled(
            format!(" AEGIS-GW v{} ", s.version),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        ),
        Span::raw("│ "),
        status_span,
        Span::raw(format!(
            "│ Data: {} │ Admin: {} │ Mode: {:?} │ RAM: {:.1} MiB │ VRAM: {:.1} MiB │ Up: {}s",
            s.data_bind, s.admin_bind, s.default_mode, s.rss_mib, s.vram_mib, s.uptime_secs
        )),
    ]);

    let p = Paragraph::new(line).block(Block::default().borders(Borders::ALL));
    f.render_widget(p, area);
}

fn render_metrics_row(f: &mut ratatui::Frame<'_>, area: Rect, s: &GatewaySnapshot) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(area);

    let left_split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(4), Constraint::Length(3)])
        .split(cols[0]);

    let think_pct = if s.total_completion_tokens > 0 {
        (s.total_reasoning_tokens as f64 / s.total_completion_tokens as f64) * 100.0
    } else {
        0.0
    };

    let perf_text = vec![
        Line::from(vec![
            Span::raw("Decode avg: "),
            Span::styled(
                format!("{:.1} tok/s", s.avg_decode_tok_s),
                Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                "  │ TTFT p50/p99: {}ms / {}ms  │ GW ovhd p99: {}μs",
                s.p50_ttft_ms, s.p99_ttft_ms, s.p99_overhead_us
            )),
        ]),
        Line::from(format!(
            "Req: {} (err: {}) │ Tokens in/out: {}/{} │ Think: {:.1}% ({})",
            s.total_requests,
            s.total_errors,
            s.total_prompt_tokens,
            s.total_completion_tokens,
            think_pct,
            s.total_reasoning_tokens
        )),
    ];
    let perf = Paragraph::new(perf_text).block(
        Block::default()
            .title(" Throughput & Latencia ")
            .borders(Borders::ALL),
    );
    f.render_widget(perf, left_split[0]);

    let spark_data: Vec<u64> = s.tok_s_history.iter().map(|v| (*v).max(0.0) as u64).collect();
    let spark = Sparkline::default()
        .block(Block::default().title(" tok/s historia ").borders(Borders::LEFT | Borders::RIGHT | Borders::BOTTOM))
        .data(&spark_data)
        .style(Style::default().fg(Color::Cyan));
    f.render_widget(spark, left_split[1]);

    let up_lines: Vec<Line<'_>> = s
        .upstreams
        .iter()
        .map(|u| {
            let slot_color = if u.in_flight as usize >= u.max_in_flight {
                Color::Yellow
            } else {
                Color::Green
            };
            Line::from(vec![
                Span::styled(&u.name, Style::default().add_modifier(Modifier::BOLD)),
                Span::raw(format!(" ({})  Slots: ", u.base_url)),
                Span::styled(
                    format!("{}/{}", u.in_flight, u.max_in_flight),
                    Style::default().fg(slot_color).add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!(
                    "  Cola: {}  Req: {}  Err: {}",
                    u.queued, u.total_requests, u.total_errors
                )),
            ])
        })
        .collect();
    let ups = Paragraph::new(up_lines).block(
        Block::default()
            .title(" Upstreams & Scheduler ")
            .borders(Borders::ALL),
    );
    f.render_widget(ups, cols[1]);
}

fn render_requests_table(f: &mut ratatui::Frame<'_>, area: Rect, s: &GatewaySnapshot) {
    let header = Row::new([
        "ID",
        "ESTADO",
        "USUARIO / PROCESO",
        "ORIGEN",
        "RUTA",
        "PII",
        "IN/OUT (THK)",
        "TTFT",
        "TOK/S",
        "OVHD",
    ])
    .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));

    let rows = s
        .active_requests
        .iter()
        .chain(s.recent_requests.iter())
        .take(25)
        .map(|r| {
            let phase_style = match r.phase {
                RequestPhase::Streaming | RequestPhase::Prefill => Style::default().fg(Color::Cyan),
                RequestPhase::Queued => Style::default().fg(Color::Yellow),
                RequestPhase::Completed => Style::default().fg(Color::Green),
                RequestPhase::Error | RequestPhase::Rejected => Style::default().fg(Color::Red),
            };
            let pii_style = if r.redacted_entities > 0 {
                Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            Row::new(vec![
                Cell::from(format!("#{}", r.id)),
                Cell::from(format!("{:?}", r.phase)).style(phase_style),
                Cell::from(r.actor.clone()),
                Cell::from(r.source_addr.clone()),
                Cell::from(format!("{}:{}", r.upstream, r.model)),
                Cell::from(r.redacted_entities.to_string()).style(pii_style),
                Cell::from(format!(
                    "{}/{} ({})",
                    r.prompt_tokens, r.completion_tokens, r.reasoning_tokens
                )),
                Cell::from(
                    r.ttft_ms
                        .map(|ms| format!("{ms}ms"))
                        .unwrap_or_else(|| "-".into()),
                ),
                Cell::from(
                    r.decode_tok_s
                        .map(|t| format!("{t:.1}"))
                        .unwrap_or_else(|| "-".into()),
                ),
                Cell::from(format!("{}μs", r.gateway_overhead_us)),
            ])
        });

    let table = Table::new(
        rows,
        [
            Constraint::Length(6),
            Constraint::Length(10),
            Constraint::Percentage(22),
            Constraint::Length(17),
            Constraint::Percentage(17),
            Constraint::Length(5),
            Constraint::Length(14),
            Constraint::Length(8),
            Constraint::Length(8),
            Constraint::Length(7),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .title(" Peticiones Activas y Recientes ")
            .borders(Borders::ALL),
    );
    f.render_widget(table, area);
}

fn render_events(f: &mut ratatui::Frame<'_>, area: Rect, s: &GatewaySnapshot) {
    let lines: Vec<Line<'_>> = s
        .recent_events
        .iter()
        .take(6)
        .map(|e| {
            Line::from(vec![
                Span::styled(
                    format!("{} ", e.timestamp.format("%H:%M:%S")),
                    Style::default().fg(Color::DarkGray),
                ),
                Span::styled(
                    format!("[{:?}] ", e.level),
                    Style::default().fg(Color::Cyan),
                ),
                Span::raw(e.message.clone()),
            ])
        })
        .collect();

    let p = Paragraph::new(lines).block(
        Block::default()
            .title(" Feed de Control y Seguridad ")
            .borders(Borders::ALL),
    );
    f.render_widget(p, area);
}
