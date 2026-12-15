//! Sample container logs for local development.
//!
//! Locally there is no Pelican panel, so the logs endpoint would always come back empty. Debug
//! builds use these made-up lines instead, marked `"source": "sample"`, so the logs tab can be
//! tried out. This module is only compiled into debug builds (`cfg(debug_assertions)` in
//! `lib.rs`/`main.rs`): release builds, and so production, never contain it.

use chrono::{DateTime, Duration, Utc};

/// Lines a container of this template might print, ending at `now`. Each call adds a heartbeat
/// line for every 30 seconds since the start, so refreshing shows new output.
pub fn sample_logs(template_slug: Option<&str>, name: &str, port: Option<u16>, now: DateTime<Utc>) -> String {
    let slug = template_slug.unwrap_or("");
    let (startup, heartbeat): (Vec<String>, fn(u32) -> String) = if slug.starts_with("game-minecraft") {
        let port = port.unwrap_or(25565);
        (
            vec![
                "Starting org.bukkit.craftbukkit.Main".into(),
                "Loading Paper for Minecraft".into(),
                "Preparing level \"world\"".into(),
                "Preparing start region for dimension minecraft:overworld".into(),
                "Preparing spawn area: 100%".into(),
                format!("Starting Minecraft server on 0.0.0.0:{port}"),
                "Done (6.214s)! For help, type \"help\"".into(),
            ],
            |i| match i % 4 {
                0 => "There are 0 of a max of 20 players online".into(),
                1 => "Saving the game (this may take a moment!)".into(),
                2 => "Saved the game".into(),
                _ => "Can't keep up! Is the server overloaded? Running 2041ms or 40 ticks behind".into(),
            },
        )
    } else if slug.starts_with("game-rust") {
        (
            vec![
                "Loading Steam client".into(),
                "Loading level: Procedural Map, seed 1337, size 3500".into(),
                "Generating terrain".into(),
                "Spawning 4129 entities".into(),
                format!("Server startup complete, listening on 0.0.0.0:{}", port.unwrap_or(28015)),
            ],
            |i| format!("Saved {} entities", 4100 + i * 7),
        )
    } else if slug.starts_with("game-palworld") {
        (
            vec![
                "Setting breakpad minidump AppID = 2394010".into(),
                "Loading world save".into(),
                format!("Running Palworld dedicated server on :{}", port.unwrap_or(8211)),
            ],
            |i| if i % 2 == 0 { "World saved".into() } else { "Player count: 0".into() },
        )
    } else if slug.starts_with("game-") {
        (
            vec![
                "Starting dedicated server".into(),
                format!("Listening on 0.0.0.0:{}", port.unwrap_or(27015)),
                "Server is ready".into(),
            ],
            |_| "Heartbeat: 0 players connected".into(),
        )
    } else {
        (
            vec![
                "Pulling image".into(),
                "Container created".into(),
                "Running database migrations".into(),
                "Migrations complete (0 pending)".into(),
                format!("Listening on http://0.0.0.0:{}", port.unwrap_or(8080)),
            ],
            |i| {
                let paths = ["/", "/health", "/api/status", "/login"];
                let path = paths[i as usize % paths.len()];
                format!("GET {path} 200 {}ms", 3 + (i * 7) % 40)
            },
        )
    };

    // The output starts ten minutes ago, or at the last full ten minutes, so it keeps growing.
    let start = now - Duration::minutes(10) - Duration::seconds(now.timestamp() % 600);
    let mut lines = vec![format!("[{}] [sample] Local sample output for \"{name}\"; not from a real container.", stamp(start))];
    for (i, line) in startup.iter().enumerate() {
        lines.push(format!("[{}] [INFO] {line}", stamp(start + Duration::seconds(i as i64 * 2 + 1))));
    }
    let ready = start + Duration::seconds(startup.len() as i64 * 2 + 1);
    let beats = ((now - ready).num_seconds().max(0) / 30) as u32;
    for i in 0..beats {
        lines.push(format!("[{}] [INFO] {}", stamp(ready + Duration::seconds(i as i64 * 30 + 30)), heartbeat(i)));
    }
    lines.join("\n")
}

fn stamp(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%d %H:%M:%S").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn minecraft_logs_name_the_port_and_grow_over_time() {
        let t = Utc.with_ymd_and_hms(2026, 12, 14, 12, 3, 0).unwrap();
        let first = sample_logs(Some("game-minecraft-paper"), "Survival", Some(25570), t);
        assert!(first.contains("0.0.0.0:25570"));
        assert!(first.contains("[sample]"));
        let later = sample_logs(Some("game-minecraft-paper"), "Survival", Some(25570), t + Duration::seconds(60));
        assert!(later.lines().count() > first.lines().count());
    }

    #[test]
    fn apps_get_web_server_lines() {
        let t = Utc.with_ymd_and_hms(2026, 12, 14, 12, 9, 0).unwrap();
        let logs = sample_logs(Some("n8n"), "n8n automations", None, t);
        assert!(logs.contains("Listening on http://0.0.0.0:8080"));
        assert!(logs.contains("GET /"));
    }
}
