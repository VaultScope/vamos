//! Custom forms as the settings of apps and game servers.
//!
//! Staff edit the form in CAMOS (`service_forms.fields`). Everything that takes orders reads the
//! app's `env_schema`, so saving a form, or choosing one for an app, writes that list again from
//! the form's fields. An app without a form keeps the list it has.

use std::collections::HashSet;

use serde_json::{json, Map, Value};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::error::ApiError;
use crate::routes::storefront::ocd::is_disallowed_ocd_env_key;

const MAX_FIELDS: usize = 64;

fn text<'a>(field: &'a Value, name: &str) -> &'a str {
    field.get(name).and_then(Value::as_str).map(str::trim).unwrap_or("")
}

fn flag(field: &Value, name: &str) -> bool {
    field.get(name).and_then(Value::as_bool).unwrap_or(false)
}

/// A limit of a number field: staff may leave it empty.
fn limit(field: &Value, name: &str) -> Option<Value> {
    match field.get(name)? {
        Value::Number(n) => Some(Value::Number(n.clone())),
        Value::String(s) => s.trim().parse::<i64>().ok().map(Value::from),
        _ => None,
    }
}

/// The settings list of an app (`env_schema`) for a form's fields, or what is wrong with them.
pub fn env_schema_from_fields(fields: &Value) -> Result<Value, String> {
    let fields = fields.as_array().ok_or("The form has no list of fields.")?;
    if fields.len() > MAX_FIELDS {
        return Err(format!("An app can have at most {MAX_FIELDS} settings."));
    }
    let mut seen: HashSet<&str> = HashSet::new();
    let mut out = Vec::with_capacity(fields.len());
    for field in fields {
        let key = text(field, "variable");
        let label = Some(text(field, "label")).filter(|s| !s.is_empty()).unwrap_or(key);
        if key.is_empty() {
            return Err(format!("\"{label}\" has no variable name."));
        }
        if is_disallowed_ocd_env_key(key) {
            return Err(format!(
                "\"{key}\" can't be used as a variable name: use letters, digits and underscores, and none of the names the platform sets itself."
            ));
        }
        if !seen.insert(key) {
            return Err(format!("The variable \"{key}\" is used twice."));
        }

        if crate::order_forms::is_priced(field) {
            return Err(format!("\"{label}\": the settings of an app or game are free and part of the order. Prices and questions after the payment are for products."));
        }

        let kind = Some(text(field, "type")).filter(|s| !s.is_empty()).unwrap_or("text");
        let default = field.get("default").and_then(Value::as_str).unwrap_or("");
        let mut entry = Map::new();
        entry.insert("key".into(), json!(key));
        entry.insert("label".into(), json!(label));
        if !text(field, "label_de").is_empty() {
            entry.insert("label_de".into(), json!(text(field, "label_de")));
        }
        entry.insert("type".into(), json!(kind));
        match kind {
            "text" | "timezone" => {}
            "number" => {
                let (min, max) = (limit(field, "min"), limit(field, "max"));
                if let (Some(a), Some(b)) = (min.as_ref().and_then(Value::as_f64), max.as_ref().and_then(Value::as_f64)) {
                    if a > b {
                        return Err(format!("\"{label}\": the smallest value is larger than the largest."));
                    }
                }
                if !default.trim().is_empty() && default.trim().parse::<f64>().is_err() {
                    return Err(format!("\"{label}\": the default has to be a number."));
                }
                if let Some(v) = min {
                    entry.insert("min".into(), v);
                }
                if let Some(v) = max {
                    entry.insert("max".into(), v);
                }
            }
            "password" => {
                entry.insert("secret".into(), json!(true));
            }
            "select" => {
                let options: Vec<&str> =
                    text(field, "options").split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
                if options.is_empty() {
                    return Err(format!("\"{label}\" has no options to choose from."));
                }
                if !default.is_empty() && !options.contains(&default) {
                    return Err(format!("\"{label}\": the default \"{default}\" is not one of the options."));
                }
                entry.insert("options".into(), json!(options));
            }
            "checkbox" => {
                let on = Some(text(field, "on")).filter(|s| !s.is_empty()).unwrap_or("true");
                let off = Some(text(field, "off")).filter(|s| !s.is_empty()).unwrap_or("false");
                if on == off {
                    return Err(format!("\"{label}\": the values for on and off are the same."));
                }
                entry.insert("on".into(), json!(on));
                entry.insert("off".into(), json!(off));
            }
            "ssh_key_selector" => {
                return Err(format!("\"{label}\": SSH keys can't be used in the settings of an app or game."));
            }
            other => return Err(format!("\"{label}\" has the unknown type \"{other}\".")),
        }
        if kind != "password" || !default.is_empty() {
            entry.insert("default".into(), json!(default));
        }
        if flag(field, "required") {
            entry.insert("required".into(), json!(true));
        }
        if !text(field, "help").is_empty() {
            entry.insert("help".into(), json!(text(field, "help")));
        }
        if !text(field, "help_de").is_empty() {
            entry.insert("help_de".into(), json!(text(field, "help_de")));
        }
        if flag(field, "advanced") {
            entry.insert("advanced".into(), json!(true));
        }
        out.push(Value::Object(entry));
    }
    Ok(Value::Array(out))
}

/// Writes a saved form into every app and game that uses it. Nothing happens (and nothing is
/// checked) for a form no app uses, so product forms work as before.
pub async fn apply_form(tx: &mut Transaction<'_, Postgres>, form: Uuid, fields: &Value) -> Result<u64, ApiError> {
    let used: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM ocd_app_templates WHERE service_form_id = $1)")
        .bind(form)
        .fetch_one(&mut **tx)
        .await?;
    if !used {
        return Ok(0);
    }
    let env = env_schema_from_fields(fields).map_err(ApiError::BadRequest)?;
    let done = sqlx::query("UPDATE ocd_app_templates SET env_schema = $1, updated_at = now() WHERE service_form_id = $2")
        .bind(env)
        .bind(form)
        .execute(&mut **tx)
        .await?;
    Ok(done.rows_affected())
}

/// The settings list for an app that is given this form. The form can't change until `tx` ends.
pub async fn env_schema_of_form(tx: &mut Transaction<'_, Postgres>, form: Uuid) -> Result<Value, ApiError> {
    let fields: Value = sqlx::query_scalar("SELECT fields FROM service_forms WHERE id = $1 FOR SHARE")
        .bind(form)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(|| ApiError::BadRequest("The chosen form doesn't exist any more.".into()))?;
    env_schema_from_fields(&fields).map_err(ApiError::BadRequest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_every_type_of_field() {
        let env = env_schema_from_fields(&json!([
            { "id": "f_1", "label": "Server name", "variable": "SERVER_NAME", "type": "text", "required": false, "options": "", "default": "My server" },
            { "id": "f_2", "label": "Join password", "variable": "SERVER_PASSWORD", "type": "password", "default": "" },
            { "id": "f_3", "label": "Players", "variable": "MAX_PLAYERS", "type": "number", "default": "32", "min": 1, "max": "32" },
            { "id": "f_4", "label": "Framework", "variable": "FRAMEWORK", "type": "select", "options": "vanilla, oxide , carbon", "default": "vanilla" },
            { "id": "f_5", "label": "New map", "variable": "NEW_MAP", "type": "checkbox", "default": "1", "on": "1", "off": "0" },
            { "id": "f_6", "label": "Time zone", "variable": "TZ", "type": "timezone", "default": "Europe/Berlin", "advanced": true },
            { "id": "f_7", "label": "Licence key", "label_de": "Lizenzschlüssel", "variable": "LICENSE", "type": "password", "required": true, "help": "Free at example.org.", "help_de": "Kostenlos bei example.org." }
        ]))
        .unwrap();
        assert_eq!(
            env,
            json!([
                { "key": "SERVER_NAME", "label": "Server name", "type": "text", "default": "My server" },
                { "key": "SERVER_PASSWORD", "label": "Join password", "type": "password", "secret": true },
                { "key": "MAX_PLAYERS", "label": "Players", "type": "number", "default": "32", "min": 1, "max": 32 },
                { "key": "FRAMEWORK", "label": "Framework", "type": "select", "default": "vanilla", "options": ["vanilla", "oxide", "carbon"] },
                { "key": "NEW_MAP", "label": "New map", "type": "checkbox", "default": "1", "on": "1", "off": "0" },
                { "key": "TZ", "label": "Time zone", "type": "timezone", "default": "Europe/Berlin", "advanced": true },
                { "key": "LICENSE", "label": "Licence key", "label_de": "Lizenzschlüssel", "type": "password", "secret": true, "required": true, "help": "Free at example.org.", "help_de": "Kostenlos bei example.org." }
            ])
        );
    }

    #[test]
    fn a_form_without_fields_means_no_settings() {
        assert_eq!(env_schema_from_fields(&json!([])).unwrap(), json!([]));
    }

    #[test]
    fn names_what_is_wrong() {
        let wrong = |f: Value| env_schema_from_fields(&json!([f])).unwrap_err();
        assert!(wrong(json!({ "label": "Name", "variable": "", "type": "text" })).contains("\"Name\" has no variable name"));
        assert!(wrong(json!({ "label": "Path", "variable": "PATH", "type": "text" })).contains("PATH"));
        assert!(wrong(json!({ "label": "X", "variable": "my-var", "type": "text" })).contains("my-var"));
        assert!(wrong(json!({ "label": "Pick", "variable": "PICK", "type": "select", "options": " , " })).contains("no options"));
        assert!(wrong(json!({ "label": "Pick", "variable": "PICK", "type": "select", "options": "a, b", "default": "c" })).contains("not one of"));
        assert!(wrong(json!({ "label": "Key", "variable": "KEY", "type": "ssh_key_selector" })).contains("SSH"));
        assert!(wrong(json!({ "label": "N", "variable": "N", "type": "number", "default": "many" })).contains("number"));
        assert!(wrong(json!({ "label": "N", "variable": "N", "type": "number", "min": 5, "max": 2 })).contains("larger"));
        assert!(wrong(json!({ "label": "B", "variable": "B", "type": "checkbox", "on": "1", "off": "1" })).contains("same"));
        assert!(wrong(json!({ "label": "Z", "variable": "Z", "type": "colour" })).contains("colour"));
        let twice = json!([{ "variable": "A", "type": "text" }, { "variable": "A", "type": "text" }]);
        assert!(env_schema_from_fields(&twice).unwrap_err().contains("used twice"));
        assert!(env_schema_from_fields(&json!({})).is_err());
    }
}
