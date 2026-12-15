//! Builds and checks the environment VaultScope sends to a Pelican egg.
//!
//! Pelican keeps only the variables an egg defines and validates each against the egg's
//! Laravel rules. Doing the same here lets an order fail with a clear message before payment
//! instead of a failed provision, and lets us replace secrets that would otherwise keep the
//! egg's published default value.

use serde_json::{Map, Value};

/// One egg variable, as `GET /api/application/eggs/{id}?include=variables` returns it.
#[derive(Debug, Clone, PartialEq)]
pub struct EggVariable {
    pub name: String,
    pub description: String,
    pub env_variable: String,
    pub default_value: String,
    pub rules: Vec<String>,
    pub user_viewable: bool,
    pub user_editable: bool,
}

fn value_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "1".into() } else { "0".into() }),
        _ => None,
    }
}

/// Reads the variables out of a raw egg object (`attributes` of an egg with `include=variables`).
pub fn egg_variables(egg_raw: &Value) -> Vec<EggVariable> {
    let Some(items) = egg_raw
        .get("relationships")
        .and_then(|r| r.get("variables"))
        .and_then(|v| v.get("data"))
        .and_then(|d| d.as_array())
    else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let a = item.get("attributes")?;
            let env_variable = a.get("env_variable")?.as_str()?.trim().to_string();
            if env_variable.is_empty() {
                return None;
            }
            let rules = match a.get("rules") {
                Some(Value::Array(arr)) => arr
                    .iter()
                    .filter_map(|r| r.as_str().map(|s| s.trim().to_string()))
                    .filter(|s| !s.is_empty())
                    .collect(),
                Some(Value::String(s)) => s
                    .split('|')
                    .map(|r| r.trim().to_string())
                    .filter(|r| !r.is_empty())
                    .collect(),
                _ => Vec::new(),
            };
            Some(EggVariable {
                name: a.get("name").and_then(|v| v.as_str()).unwrap_or(&env_variable).to_string(),
                description: a
                    .get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                default_value: a.get("default_value").and_then(value_to_string).unwrap_or_default(),
                rules,
                user_viewable: a.get("user_viewable").and_then(|v| v.as_bool()).unwrap_or(false),
                user_editable: a.get("user_editable").and_then(|v| v.as_bool()).unwrap_or(false),
                env_variable,
            })
        })
        .collect()
}

fn has_rule(v: &EggVariable, rule: &str) -> bool {
    v.rules.iter().any(|r| r.eq_ignore_ascii_case(rule))
}

fn rule_arg<'a>(v: &'a EggVariable, rule: &str) -> Option<&'a str> {
    v.rules.iter().find_map(|r| {
        let (name, arg) = r.split_once(':')?;
        name.trim().eq_ignore_ascii_case(rule).then_some(arg.trim())
    })
}

fn rule_max(v: &EggVariable) -> Option<usize> {
    rule_arg(v, "max").and_then(|n| n.parse().ok())
}

/// A variable that holds a credential (password, secret, token, key). Eggs are public, so any
/// non-empty default of such a variable is a published password, and its value is never
/// echoed back to the browser.
pub fn is_secret_variable(env_variable: &str) -> bool {
    let up = env_variable.to_ascii_uppercase();
    up.contains("PASS")
        || up.contains("PWD")
        || up.contains("SECRET")
        || up.contains("TOKEN")
        || up.contains("APIKEY")
        || up.contains("API_KEY")
        || up.contains("PRIVATE")
        || up.contains("CREDENTIAL")
        || up.contains("TOTP")
        || up.contains("LICENSE")
        || up.contains("RCON")
        || up.contains("JWT")
        || up.contains("SALT")
        || up.contains("SIGNATURE")
        || up.contains("DATABASE_URL")
        || up.contains("CONNECTION_STRING")
        || up.contains("WEBHOOK")
        || up.ends_with("_DSN")
        || up == "DSN"
        || up.ends_with("_KEY")
        || up == "KEY"
        || up.ends_with("_HASH")
}

/// Replaces every secret that is empty-but-required or still equal to the egg's published
/// default. `generate(len)` must return an alphanumeric secret of exactly `len` characters.
/// Returns the env names that were replaced.
pub fn harden_egg_secrets(
    vars: &[EggVariable],
    env: &mut Map<String, Value>,
    preferred: &str,
    generate: &dyn Fn(usize) -> String,
) -> Vec<String> {
    let mut replaced = Vec::new();
    for v in vars.iter().filter(|v| is_secret_variable(&v.env_variable)) {
        let current = env.get(&v.env_variable).and_then(value_to_string).unwrap_or_default();
        let missing_required = current.is_empty() && has_rule(v, "required");
        let published_default = !v.default_value.is_empty() && current == v.default_value;
        if !(missing_required || published_default) {
            continue;
        }
        let max = rule_max(v).unwrap_or(32).clamp(8, 64);
        let len = max.min(20);
        let secret = if !preferred.is_empty()
            && preferred.len() <= max
            && preferred.chars().all(|c| c.is_ascii_alphanumeric())
        {
            preferred.to_string()
        } else {
            generate(len)
        };
        env.insert(v.env_variable.clone(), Value::String(secret));
        replaced.push(v.env_variable.clone());
    }
    replaced
}

/// Checks the environment against each variable's rules the way Pelican will, so a bad value
/// is reported up front. Supports required, nullable, string, boolean, integer, numeric,
/// min, max and in; other rules (for example regex) are left to Pelican.
pub fn validate_egg_environment(vars: &[EggVariable], env: &Map<String, Value>) -> Result<(), String> {
    for v in vars {
        let value = env
            .get(&v.env_variable)
            .and_then(value_to_string)
            .unwrap_or_else(|| v.default_value.clone());
        let label = format!("{} ({})", v.name, v.env_variable);
        if value.is_empty() {
            if has_rule(v, "required") {
                return Err(format!("{} is required.", label));
            }
            continue;
        }
        let numeric = has_rule(v, "integer") || has_rule(v, "numeric");
        if has_rule(v, "boolean") && !matches!(value.as_str(), "0" | "1" | "true" | "false") {
            return Err(format!("{} must be 0 or 1.", label));
        }
        if has_rule(v, "integer") && value.parse::<i64>().is_err() {
            return Err(format!("{} must be a whole number.", label));
        }
        if has_rule(v, "numeric") && value.parse::<f64>().is_err() {
            return Err(format!("{} must be a number.", label));
        }
        let size = |s: &str| -> f64 {
            if numeric {
                s.parse::<f64>().unwrap_or(0.0)
            } else {
                s.chars().count() as f64
            }
        };
        if let Some(max) = rule_arg(v, "max").and_then(|n| n.parse::<f64>().ok()) {
            if size(&value) > max {
                return Err(if numeric {
                    format!("{} may not be greater than {}.", label, max)
                } else {
                    format!("{} may not be longer than {} characters.", label, max)
                });
            }
        }
        if let Some(min) = rule_arg(v, "min").and_then(|n| n.parse::<f64>().ok()) {
            if size(&value) < min {
                return Err(if numeric {
                    format!("{} must be at least {}.", label, min)
                } else {
                    format!("{} must be at least {} characters.", label, min)
                });
            }
        }
        if let Some(list) = rule_arg(v, "in") {
            if !list.split(',').any(|opt| opt.trim() == value) {
                return Err(format!("{} must be one of: {}.", label, list));
            }
        }
    }
    Ok(())
}

/// Keys of `wanted` that the egg does not define. Pelican drops them silently, so they never
/// reach the container.
pub fn undefined_keys<'a>(vars: &[EggVariable], wanted: impl IntoIterator<Item = &'a String>) -> Vec<String> {
    wanted
        .into_iter()
        .filter(|k| !vars.iter().any(|v| &v.env_variable == *k))
        .cloned()
        .collect()
}

/// Picks the image for a new server: the catalog image when the egg offers it, else an image
/// with the same tag, else the egg's own default, else the first offered image. (The image
/// map is keyed by label, so "first" is alphabetical and must stay the last resort.)
pub fn choose_egg_image(egg_raw: &Value, wanted: Option<&str>) -> Option<String> {
    let offered: Vec<String> = egg_raw
        .get("docker_images")
        .and_then(|v| v.as_object())
        .map(|m| m.values().filter_map(|v| v.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    let egg_default = egg_raw
        .get("docker_image")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if offered.is_empty() {
        return egg_default;
    }
    if let Some(w) = wanted.map(str::trim).filter(|s| !s.is_empty()) {
        if offered.iter().any(|o| o == w) {
            return Some(w.to_string());
        }
        if let Some((_, tag)) = w.rsplit_once(':') {
            if let Some(m) = offered.iter().find(|o| o.rsplit_once(':').map(|(_, t)| t) == Some(tag)) {
                return Some(m.clone());
            }
        }
    }
    if let Some(d) = egg_default.filter(|d| offered.contains(d)) {
        return Some(d);
    }
    offered.first().cloned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn var(env: &str, def: &str, rules: &[&str]) -> EggVariable {
        EggVariable {
            name: env.to_string(),
            description: String::new(),
            env_variable: env.to_string(),
            default_value: def.to_string(),
            rules: rules.iter().map(|s| s.to_string()).collect(),
            user_viewable: true,
            user_editable: false,
        }
    }

    fn gen(n: usize) -> String {
        "g".repeat(n)
    }

    #[test]
    fn reads_variables_from_raw_egg() {
        let raw = json!({"relationships":{"variables":{"data":[
            {"attributes":{"name":"Superuser Password","env_variable":"PGPASSWORD","default_value":"Pl3453Ch4n63M3!",
             "rules":["required","string","max:20"],"user_viewable":true,"user_editable":false}},
            {"attributes":{"name":"Port","env_variable":"DRIVER_PORT","default_value":25568,"rules":"required|string|max:10"}}
        ]}}});
        let vars = egg_variables(&raw);
        assert_eq!(vars.len(), 2);
        assert_eq!(vars[0].rules, vec!["required", "string", "max:20"]);
        assert_eq!(vars[1].default_value, "25568");
        assert_eq!(vars[1].rules, vec!["required", "string", "max:10"]);
    }

    #[test]
    fn replaces_published_default_and_empty_required_secrets() {
        let vars = vec![
            var("PGPASSWORD", "Pl3453Ch4n63M3!", &["required", "string", "max:20"]),
            var("SERVER_PASSWORD", "P@55w0rd", &["required", "string"]),
            var("MONGO_USER_PASS", "", &["required", "string"]),
            var("ACCESS_TOKEN", "", &["nullable", "string"]),
            var("PGUSER", "pelican", &["required", "string", "max:20"]),
        ];
        let mut env = Map::new();
        env.insert("PGPASSWORD".into(), json!("Pl3453Ch4n63M3!"));
        env.insert("SERVER_PASSWORD".into(), json!("P@55w0rd"));
        env.insert("MONGO_USER_PASS".into(), json!(""));
        env.insert("ACCESS_TOKEN".into(), json!(""));
        env.insert("PGUSER".into(), json!("pelican"));
        let replaced = harden_egg_secrets(&vars, &mut env, "Abcdef1234567890wxyz", &gen);
        assert_eq!(replaced, vec!["PGPASSWORD", "SERVER_PASSWORD", "MONGO_USER_PASS"]);
        assert_eq!(env["PGPASSWORD"], json!("Abcdef1234567890wxyz"));
        assert_eq!(env["MONGO_USER_PASS"], json!("Abcdef1234567890wxyz"));
        assert_eq!(env["ACCESS_TOKEN"], json!(""), "optional git token stays empty");
        assert_eq!(env["PGUSER"], json!("pelican"), "usernames are not secrets");
    }

    #[test]
    fn keeps_a_customer_password_and_respects_max_length() {
        let vars = vec![var("PGPASSWORD", "Pl3453Ch4n63M3!", &["required", "max:12"])];
        let mut env = Map::new();
        env.insert("PGPASSWORD".into(), json!("mine-1234"));
        assert!(harden_egg_secrets(&vars, &mut env, "x", &gen).is_empty());
        assert_eq!(env["PGPASSWORD"], json!("mine-1234"));

        env.insert("PGPASSWORD".into(), json!("Pl3453Ch4n63M3!"));
        harden_egg_secrets(&vars, &mut env, "TwentyCharsLongAbcde", &gen);
        assert_eq!(env["PGPASSWORD"], json!("gggggggggggg"), "too long for max:12, so a fresh one");
    }

    #[test]
    fn validation_matches_pelican_rules() {
        let vars = vec![
            var("PGPASSWORD", "", &["required", "string", "max:20"]),
            var("AUTO_UPDATE", "0", &["required", "boolean"]),
            var("COOKIE", "", &["nullable", "in:0,1"]),
            var("PORT", "", &["nullable", "integer", "max:65535"]),
        ];
        let mut env = Map::new();
        assert_eq!(
            validate_egg_environment(&vars, &env).unwrap_err(),
            "PGPASSWORD (PGPASSWORD) is required."
        );
        env.insert("PGPASSWORD".into(), json!("a".repeat(21)));
        assert!(validate_egg_environment(&vars, &env).unwrap_err().contains("longer than 20"));
        env.insert("PGPASSWORD".into(), json!("ok"));
        assert!(validate_egg_environment(&vars, &env).is_ok());
        env.insert("AUTO_UPDATE".into(), json!("yes"));
        assert!(validate_egg_environment(&vars, &env).unwrap_err().contains("0 or 1"));
        env.insert("AUTO_UPDATE".into(), json!("1"));
        env.insert("COOKIE".into(), json!("2"));
        assert!(validate_egg_environment(&vars, &env).unwrap_err().contains("one of"));
        env.insert("COOKIE".into(), json!("1"));
        env.insert("PORT".into(), json!("70000"));
        assert!(validate_egg_environment(&vars, &env).unwrap_err().contains("greater than"));
        env.insert("PORT".into(), json!("8080"));
        assert!(validate_egg_environment(&vars, &env).is_ok());
    }

    #[test]
    fn secret_detection_covers_tokens_but_not_ordinary_settings() {
        for k in ["PGPASSWORD", "SERVER_PASSWORD", "MONGO_USER_PASS", "ACCESS_TOKEN", "GIT_ACCESS_TOKEN", "API_KEY", "APP_SECRET"] {
            assert!(is_secret_variable(k), "{k}");
        }
        for k in ["PGUSER", "MAIN_FILE", "BUN_PACKAGES", "PY_PACKAGES", "GIT_ADDRESS", "KEYCLOAK_URL", "DRIVER_PORT"] {
            assert!(!is_secret_variable(k), "{k}");
        }
    }

    #[test]
    fn reports_keys_the_egg_does_not_define() {
        let vars = vec![var("OCD_APP_SLUG", "custom", &[])];
        let wanted = vec!["OCD_APP_SLUG".to_string(), "FORGEJO__server__ROOT_URL".to_string()];
        assert_eq!(undefined_keys(&vars, &wanted), vec!["FORGEJO__server__ROOT_URL"]);
    }

    #[test]
    fn image_choice_prefers_catalog_then_tag_then_egg_default() {
        let egg = json!({
            "docker_image": "ghcr.io/pelican-eggs/yolks:python_3.14",
            "docker_images": {
                "Python 3.10": "ghcr.io/pelican-eggs/yolks:python_3.10",
                "Python 3.13": "ghcr.io/pelican-eggs/yolks:python_3.13",
                "Python 3.14": "ghcr.io/pelican-eggs/yolks:python_3.14"
            }
        });
        assert_eq!(
            choose_egg_image(&egg, Some("ghcr.io/pelican-eggs/yolks:python_3.13")).as_deref(),
            Some("ghcr.io/pelican-eggs/yolks:python_3.13")
        );
        assert_eq!(
            choose_egg_image(&egg, Some("ghcr.io/parkervcp/yolks:python_3.13")).as_deref(),
            Some("ghcr.io/pelican-eggs/yolks:python_3.13"),
            "same tag from another registry"
        );
        assert_eq!(
            choose_egg_image(&egg, Some("postgres:16-alpine")).as_deref(),
            Some("ghcr.io/pelican-eggs/yolks:python_3.14"),
            "unknown image falls back to the egg default, not the alphabetically first"
        );
        assert_eq!(choose_egg_image(&egg, None).as_deref(), Some("ghcr.io/pelican-eggs/yolks:python_3.14"));
    }
}

/// A release name the VaultScope Apps egg accepts in `APP_VERSION`: 1..32 characters of
/// letters, digits, `.`, `_` or `-` (it ends up in download URLs inside the install script).
pub fn is_valid_app_version(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 32
        && v.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && !v.starts_with(['.', '-'])
}

#[cfg(test)]
mod app_version_tests {
    use super::is_valid_app_version;

    #[test]
    fn accepts_release_names_and_rejects_shell_or_path_tricks() {
        for ok in ["1.25.3", "28.4.0", "2.5.13", "0.40.6", "17.0.2", "1.0.0-rc.1"] {
            assert!(is_valid_app_version(ok), "{ok}");
        }
        for bad in ["", "latest; rm -rf /", "../1.0", "-1", "1 2", "$(id)", "a/b", &"9".repeat(33)] {
            assert!(!is_valid_app_version(bad), "{bad}");
        }
    }
}
