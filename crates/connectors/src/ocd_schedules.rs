//! What a server does by itself at set times: restarts, backups and console commands. The panel
//! keeps the schedules and runs them. It leaves suspended servers alone.

use std::collections::BTreeSet;

use reqwest::Method;
use serde_json::{json, Value};

use crate::ocd_engine::OcdEngine;
use crate::ocd_live::{PanelError, DAILY};
use crate::ConnectorError;

/// When something runs, as five cron fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cron {
    pub minute: String,
    pub hour: String,
    pub day_of_month: String,
    pub month: String,
    /// 0 and 7 are Sunday.
    pub day_of_week: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleStep {
    /// `power`, `backup` or `command`. The panel may know more kinds.
    pub action: String,
    /// The power signal or the command.
    pub payload: String,
    /// How long it waits after the step before, up to 900.
    pub wait_seconds: i64,
}

/// What a schedule is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulePlan {
    pub name: String,
    pub on: bool,
    pub only_when_online: bool,
    pub cron: Cron,
    pub timezone: String,
    pub steps: Vec<ScheduleStep>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule {
    pub id: i64,
    pub plan: SchedulePlan,
    pub running: bool,
    pub last_at: Option<String>,
    pub next_at: Option<String>,
}

/// The values one cron field stands for, or `None` if it isn't one. Names such as `MON` are not used here.
fn values(field: &str, from: u32, to: u32) -> Option<BTreeSet<u32>> {
    let number = |s: &str| s.parse::<u32>().ok().filter(|n| s.bytes().all(|b| b.is_ascii_digit()) && (from..=to).contains(n));
    let mut all = BTreeSet::new();
    for part in field.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((range, step)) => (range, step.parse::<u32>().ok().filter(|n| *n > 0 && *n <= to)?),
            None => (part, 1),
        };
        let (first, last) = match range.split_once('-') {
            _ if range == "*" => (from, to),
            Some((a, b)) => (number(a)?, number(b)?),
            None if part.contains('/') => return None,
            None => (number(range)?, number(range)?),
        };
        if first > last {
            return None;
        }
        all.extend((first..=last).step_by(step as usize));
    }
    Some(all)
}

impl Cron {
    /// Refuses what isn't a time, never comes, or comes more often than every five minutes.
    pub fn check(&self) -> Result<(), &'static str> {
        const WRONG: &str = "This isn't a valid time.";
        if [&self.minute, &self.hour, &self.day_of_month, &self.month, &self.day_of_week].iter().any(|f| f.len() > 60) {
            return Err(WRONG);
        }
        let minutes: Vec<u32> = values(&self.minute, 0, 59).ok_or(WRONG)?.into_iter().collect();
        values(&self.hour, 0, 23).ok_or(WRONG)?;
        let days = values(&self.day_of_month, 1, 31).ok_or(WRONG)?;
        let months = values(&self.month, 1, 12).ok_or(WRONG)?;
        values(&self.day_of_week, 0, 7).ok_or(WRONG)?;
        let around = minutes.first().map(|m| m + 60);
        if minutes.iter().copied().chain(around).collect::<Vec<_>>().windows(2).any(|w| w[1] - w[0] < 5) {
            return Err("A schedule can run every five minutes at most.");
        }
        let length = |month: &u32| match month { 2 => 29, 4 | 6 | 9 | 11 => 30, _ => 31 };
        if self.day_of_week == "*" && !months.iter().any(|m| days.iter().any(|d| *d <= length(m))) {
            return Err("This day doesn't exist in the chosen month.");
        }
        Ok(())
    }
}

fn read(attributes: &Value) -> Option<Schedule> {
    let text = |v: &Value| v.as_str().map(str::to_string).or_else(|| v.as_i64().map(|n| n.to_string()));
    let cron = |name: &str| text(&attributes["cron"][name]).unwrap_or_else(|| "*".into());
    let mut steps: Vec<(i64, ScheduleStep)> = attributes
        .pointer("/relationships/tasks/data")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|row| &row["attributes"])
        .map(|t| {
            (
                t["sequence_id"].as_i64().unwrap_or(0),
                ScheduleStep {
                    action: text(&t["action"]).unwrap_or_default(),
                    payload: text(&t["payload"]).unwrap_or_default(),
                    wait_seconds: t["time_offset"].as_i64().unwrap_or(0),
                },
            )
        })
        .collect();
    steps.sort_by_key(|(order, _)| *order);
    Some(Schedule {
        id: attributes["id"].as_i64()?,
        plan: SchedulePlan {
            name: text(&attributes["name"]).unwrap_or_default(),
            on: attributes["is_active"].as_bool().unwrap_or(true),
            only_when_online: attributes["only_when_online"].as_bool().unwrap_or(false),
            cron: Cron {
                minute: cron("minute"),
                hour: cron("hour"),
                day_of_month: cron("day_of_month"),
                month: cron("month"),
                day_of_week: cron("day_of_week"),
            },
            timezone: text(&attributes["timezone"]).unwrap_or_else(|| "UTC".into()),
            steps: steps.into_iter().map(|(_, step)| step).collect(),
        },
        running: attributes["is_processing"].as_bool().unwrap_or(false),
        last_at: text(&attributes["last_run_at"]),
        next_at: text(&attributes["next_run_at"]),
    })
}

fn body(plan: &SchedulePlan) -> Value {
    json!({
        "name": plan.name, "is_active": plan.on, "only_when_online": plan.only_when_online, "timezone": plan.timezone,
        "minute": plan.cron.minute, "hour": plan.cron.hour, "day_of_month": plan.cron.day_of_month,
        "month": plan.cron.month, "day_of_week": plan.cron.day_of_week,
    })
}

impl OcdEngine {
    /// The schedules of a server, without the one of the nightly backup, which has its own switch.
    pub async fn list_schedules(&self, server_identifier: &str) -> Result<Vec<Schedule>, PanelError> {
        let answer = self.ask_client_api(Method::GET, server_identifier, "/schedules", None).await?;
        let rows = answer.get("data").and_then(Value::as_array).cloned().unwrap_or_default();
        Ok(rows.iter().filter_map(|row| read(&row["attributes"])).filter(|s| s.plan.name != DAILY).collect())
    }

    pub async fn create_schedule(&self, server_identifier: &str, plan: &SchedulePlan) -> Result<i64, PanelError> {
        let made = self.ask_client_api(Method::POST, server_identifier, "/schedules", Some(body(plan))).await?;
        let id = made
            .pointer("/attributes/id")
            .and_then(Value::as_i64)
            .ok_or_else(|| PanelError::Panel(ConnectorError::Api("unreadable schedule from the panel".into())))?;
        for (i, step) in plan.steps.iter().enumerate() {
            let task = json!({
                "action": step.action, "payload": step.payload, "time_offset": step.wait_seconds,
                "sequence_id": i + 1, "continue_on_failure": false,
            });
            if let Err(e) =
                self.ask_client_api(Method::POST, server_identifier, &format!("/schedules/{id}/tasks"), Some(task)).await
            {
                // Half a schedule would do something nobody asked for.
                let _ = self.delete_schedule(server_identifier, id).await;
                return Err(e);
            }
        }
        Ok(id)
    }

    /// Changes a schedule and gives its ID back. With other steps it is made anew and the old one
    /// goes afterwards, so that there is never one with only some of its steps.
    pub async fn change_schedule(&self, server_identifier: &str, old: &Schedule, plan: &SchedulePlan) -> Result<i64, PanelError> {
        if old.plan.steps == plan.steps {
            let path = format!("/schedules/{}", old.id);
            self.ask_client_api(Method::POST, server_identifier, &path, Some(body(plan))).await?;
            return Ok(old.id);
        }
        let id = self.create_schedule(server_identifier, plan).await?;
        if let Err(e) = self.delete_schedule(server_identifier, old.id).await {
            let _ = self.delete_schedule(server_identifier, id).await;
            return Err(e);
        }
        Ok(id)
    }

    pub async fn delete_schedule(&self, server_identifier: &str, id: i64) -> Result<(), PanelError> {
        self.ask_client_api(Method::DELETE, server_identifier, &format!("/schedules/{id}"), None).await.map(|_| ())
    }

    /// Runs a schedule once, now.
    pub async fn run_schedule(&self, server_identifier: &str, id: i64) -> Result<(), PanelError> {
        self.ask_client_api(Method::POST, server_identifier, &format!("/schedules/{id}/execute"), Some(json!({}))).await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cron(text: &str) -> Cron {
        let f: Vec<String> = text.split(' ').map(str::to_string).collect();
        Cron { minute: f[0].clone(), hour: f[1].clone(), day_of_month: f[2].clone(), month: f[3].clone(), day_of_week: f[4].clone() }
    }

    #[test]
    fn only_real_times_are_accepted() {
        for good in ["0 4 * * *", "*/5 * * * *", "0,30 8-18 * * 1-5", "15 */6 * * *", "0 0 29 2 *", "0 3 31 * *", "0 4 31 2 1", "59 23 1 1 7"] {
            assert_eq!(cron(good).check(), Ok(()), "{good}");
        }
        for bad in ["* * * * *", "*/4 * * * *", "0,3 * * * *", "0,58 * * * *", "60 4 * * *", "0 24 * * *", "0 4 0 * *", "0 4 31 2 *", "0 4 31 4,6 *", "0 4 * 13 *", "0 4 * * 8", "0 4 * * MON", "5-1 * * * *", "*/0 * * * *", "5/10 * * * *", " * * * *", "+5 * * * *"] {
            assert!(cron(bad).check().is_err(), "{bad}");
        }
    }

    #[test]
    fn the_panels_answer_is_read_in_the_order_of_its_steps() {
        let s = read(&json!({
            "id": 9, "name": "Restart", "cron": { "minute": 0, "hour": "4", "day_of_month": "*", "month": "*", "day_of_week": "1" },
            "timezone": "Europe/Berlin", "is_active": false, "is_processing": true, "only_when_online": true,
            "last_run_at": null, "next_run_at": "2026-12-28T04:00:00+01:00",
            "relationships": { "tasks": { "data": [
                { "attributes": { "sequence_id": 2, "action": "power", "payload": "restart", "time_offset": 300 } },
                { "attributes": { "sequence_id": 1, "action": "command", "payload": "say Restart in 5 minutes", "time_offset": 0 } }
            ] } }
        }))
        .unwrap();
        assert_eq!((s.id, s.plan.on, s.running, s.plan.only_when_online), (9, false, true, true));
        assert_eq!((s.plan.cron.minute.as_str(), s.plan.cron.day_of_week.as_str()), ("0", "1"));
        assert_eq!(s.plan.steps.iter().map(|t| (t.action.as_str(), t.wait_seconds)).collect::<Vec<_>>(), [("command", 0), ("power", 300)]);
        assert!(s.last_at.is_none() && s.next_at.is_some());
    }
}
