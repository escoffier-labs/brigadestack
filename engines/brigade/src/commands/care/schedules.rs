//! Backend-specific care schedule parsing and validation matching Python `brigade.care_schedules`.

use std::collections::BTreeMap;

const SCHTASKS_WEEKDAYS: &[&str] = &["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];

/// Map the supported 5-field cron subset to Windows Task Scheduler `/SC` flags.
pub fn schtasks_schedule_flags(schedule: &str) -> Result<String, String> {
    let fields: Vec<&str> = schedule.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(format!(
            "unsupported care schedule for schtasks: {schedule}"
        ));
    }
    let (minute, hour, day, month, weekday) =
        (fields[0], fields[1], fields[2], fields[3], fields[4]);
    if hour == "*" && day == "*" && month == "*" && weekday == "*" {
        if let Some(rest) = minute.strip_prefix("*/") {
            let every: u32 = rest
                .parse()
                .map_err(|_| format!("unsupported care schedule for schtasks: {schedule}"))?;
            if every == 0 {
                return Err(format!(
                    "unsupported care schedule for schtasks: {schedule}"
                ));
            }
            return Ok(format!("/SC MINUTE /MO {every}"));
        }
    }
    let minute_i: u32 = minute
        .parse()
        .map_err(|_| format!("unsupported care schedule for schtasks: {schedule}"))?;
    let hour_i: u32 = hour
        .parse()
        .map_err(|_| format!("unsupported care schedule for schtasks: {schedule}"))?;
    if minute_i > 59 || hour_i > 23 {
        return Err(format!(
            "unsupported care schedule for schtasks: {schedule}"
        ));
    }
    let start = format!("{hour_i:02}:{minute_i:02}");
    if day == "*" && month == "*" && weekday == "*" {
        return Ok(format!("/SC DAILY /ST {start}"));
    }
    if day == "*" && month == "*" && weekday != "*" {
        let mut weekday_i: usize = weekday
            .parse()
            .map_err(|_| format!("unsupported care schedule for schtasks: {schedule}"))?;
        if weekday_i == 7 {
            weekday_i = 0;
        }
        if weekday_i > 6 {
            return Err(format!(
                "unsupported care schedule for schtasks: {schedule}"
            ));
        }
        return Ok(format!(
            "/SC WEEKLY /D {} /ST {start}",
            SCHTASKS_WEEKDAYS[weekday_i]
        ));
    }
    Err(format!(
        "unsupported care schedule for schtasks: {schedule}"
    ))
}

/// If `schedule` is `*/N * * * *` (with N > 0), return `Some(N * 60)` seconds for launchd `StartInterval`.
pub fn launchd_interval_seconds(schedule: &str) -> Option<u64> {
    let fields: Vec<&str> = schedule.split_whitespace().collect();
    if fields.len() != 5 {
        return None;
    }
    let (minute, hour, day, month, weekday) =
        (fields[0], fields[1], fields[2], fields[3], fields[4]);
    if hour == "*" && day == "*" && month == "*" && weekday == "*" {
        if let Some(rest) = minute.strip_prefix("*/") {
            if let Ok(every) = rest.parse::<u64>() {
                if every > 0 {
                    return Some(every * 60);
                }
            }
        }
    }
    None
}

/// Parse a launchd calendar schedule (`M H * * *` or `M H * * W`) into `(minute, hour, optional weekday)`.
pub fn launchd_calendar_fields(schedule: &str) -> Result<(u32, u32, Option<u32>), String> {
    let fields: Vec<&str> = schedule.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(format!("unsupported care schedule for launchd: {schedule}"));
    }
    let (minute, hour, day, month, weekday) =
        (fields[0], fields[1], fields[2], fields[3], fields[4]);
    let minute_i: u32 = minute
        .parse()
        .map_err(|_| format!("unsupported care schedule for launchd: {schedule}"))?;
    let hour_i: u32 = hour
        .parse()
        .map_err(|_| format!("unsupported care schedule for launchd: {schedule}"))?;
    let weekday_i = if weekday == "*" {
        None
    } else {
        Some(
            weekday
                .parse::<u32>()
                .map_err(|_| format!("unsupported care schedule for launchd: {schedule}"))?,
        )
    };
    if day != "*" || month != "*" || minute_i > 59 || hour_i > 23 {
        return Err(format!("unsupported care schedule for launchd: {schedule}"));
    }
    if let Some(w) = weekday_i {
        if w > 7 {
            return Err(format!("unsupported care schedule for launchd: {schedule}"));
        }
    }
    Ok((minute_i, hour_i, weekday_i))
}

pub fn validate_schedule(backend: &str, value: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err("care schedule must not be empty".to_string());
    }
    match backend {
        "launchd" => {
            if launchd_interval_seconds(value).is_some() {
                return Ok(());
            }
            launchd_calendar_fields(value).map(|_| ())
        }
        "schtasks" => schtasks_schedule_flags(value).map(|_| ()),
        _ => Ok(()),
    }
}

pub fn parse_schedule_specs(
    specs: &[String],
    selected_ids: &[&str],
    known_ids: &[&str],
    backend: &str,
) -> Result<BTreeMap<String, String>, String> {
    let mut parsed = BTreeMap::new();
    for raw in specs {
        let Some((id, val)) = raw.split_once('=') else {
            return Err("care --schedule must use JOB_ID=VALUE".to_string());
        };
        let id = id.trim();
        let val = val.trim();
        if id.is_empty() || val.is_empty() {
            return Err("care --schedule must use JOB_ID=VALUE".to_string());
        }
        if !known_ids.contains(&id) {
            return Err(format!("unknown care entry in --schedule: {id}"));
        }
        if !selected_ids.contains(&id) {
            return Err(format!("care --schedule requires selected entry: {id}"));
        }
        if parsed.contains_key(id) {
            return Err(format!("duplicate care schedule for entry: {id}"));
        }
        validate_schedule(backend, val)?;
        parsed.insert(id.to_string(), val.to_string());
    }
    Ok(parsed)
}
