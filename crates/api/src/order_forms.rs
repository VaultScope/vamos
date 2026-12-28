//! Order forms: what a product asks for besides its plan, and what each answer costs.
//!
//! Staff build the form in CAMOS (`service_forms.fields`). A field without any of the keys below
//! is one from before: it is passed on as it was. The new keys, all optional:
//!
//! - `choices`: what a select offers, each with an `id`, names in both languages and a price.
//! - `price`: what a switch costs while it is on, or one unit of a number.
//! - `when: "after"`: asked once the order is paid. Setup waits for the answer.
//! - `source`: where the choices come from (an option of ReliableSite, or a system or location of
//!   Hetzner Cloud). A product that doesn't have them doesn't ask.
//! - `only`: the products a field or a choice is for.
//!
//! A price is `monthly` and `once`, or a `markup` in percent on what the provider charges. What the
//! provider charges (`cost_monthly`, `cost_once`) never leaves the staff routes.
//!
//! The payment, the discount preview and the order all take their amounts from here. The answers
//! are written down in `services.config.order_form` with their prices, so that a later change to
//! the form changes no order.

use std::collections::{HashMap, HashSet};

use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sqlx::{PgPool, Postgres, Transaction};
use utoipa::ToSchema;
use uuid::Uuid;
use vaultscope_connectors::reliablesite::OrderBillingCycle;
use vaultscope_db::models::{BillingCycle, Product, ReliableSiteAddon};

use crate::error::ApiError;
use crate::reliablesite_catalog::{self, DedicatedPricingPolicy, ReliableSiteConfigGroupView};
use crate::state::AppState;

const MAX_FIELDS: usize = 64;
const MAX_CHOICES: usize = 100;
const MAX_TEXT: usize = 4000;
/// Names in an order's `config` that mean something else.
const TAKEN: [&str; 14] = [
    "order_form", "config_options", "configOptions", "app_slug", "ocd_template_slug", "env", "provider", "raw_response",
    "promo_code", "billing_cycle", "order_notes", "password", "root_password", "quote_line_items",
];
/// Marks the setup job of an order that still waits for answers.
const WAITING: &str = "details";

const RELIABLESITE: &str = "reliablesite";
const HETZNER_CLOUD: &str = "hetzner_cloud";

/* ── Reading a form ─────────────────────────────────────────────────────────── */

fn text<'a>(v: &'a Value, name: &str) -> &'a str {
    v.get(name).and_then(Value::as_str).map(str::trim).unwrap_or("")
}

fn some_text(v: &Value, name: &str) -> Option<String> {
    Some(text(v, name)).filter(|s| !s.is_empty()).map(str::to_string)
}

fn flag(v: &Value, name: &str) -> bool {
    v.get(name).and_then(Value::as_bool).unwrap_or(false)
}

fn list<'a>(v: &'a Value, name: &str) -> &'a [Value] {
    v.get(name).and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[])
}

/// An amount as staff typed it. An empty one is none.
fn amount(v: &Value, name: &str) -> Result<Option<Decimal>, String> {
    let raw = match v.get(name) {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(s)) => s.trim().replace(',', "."),
        Some(Value::Number(n)) => n.to_string(),
        Some(_) => return Err("A price has to be a number.".into()),
    };
    if raw.is_empty() {
        return Ok(None);
    }
    let d: Decimal = raw.parse().map_err(|_| format!("\"{raw}\" is not a price."))?;
    if d < Decimal::ZERO || d > Decimal::from(100_000) {
        return Err(format!("The price {raw} has to be between 0 and 100,000."));
    }
    Ok(Some(d))
}

fn number(v: &Value, name: &str) -> Option<f64> {
    match v.get(name)? {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// What staff set as a price: fixed amounts, or a markup on what the provider charges.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Rule {
    monthly: Option<Decimal>,
    once: Option<Decimal>,
    markup: Option<Decimal>,
    cost_monthly: Option<Decimal>,
    cost_once: Option<Decimal>,
}

impl Rule {
    fn read(v: &Value) -> Result<Self, String> {
        Ok(Self {
            monthly: amount(v, "monthly")?,
            once: amount(v, "once")?,
            markup: amount(v, "markup")?,
            cost_monthly: amount(v, "cost_monthly")?,
            cost_once: amount(v, "cost_once")?,
        })
    }

    /// For one payment that covers `months`, and once.
    fn retail(&self, months: u32) -> (Decimal, Decimal) {
        let with_markup = |cost: Option<Decimal>, markup: Decimal| {
            (cost.unwrap_or_default() * (Decimal::ONE + markup / Decimal::ONE_HUNDRED)).round_dp(2)
        };
        let (monthly, once) = match self.markup {
            Some(m) => (with_markup(self.cost_monthly, m), with_markup(self.cost_once, m)),
            None => (self.monthly.unwrap_or_default(), self.once.unwrap_or_default()),
        };
        ((monthly * Decimal::from(months)).round_dp(2), once.round_dp(2))
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Source {
    /// A group of options of a ReliableSite server.
    Group(i32),
    System,
    Location,
}

fn source_of(field: &Value) -> Result<Option<Source>, String> {
    let Some(s) = field.get("source").filter(|s| !s.is_null()) else { return Ok(None) };
    match (text(s, "provider"), text(s, "what")) {
        (RELIABLESITE, _) => number(s, "group")
            .map(|n| Some(Source::Group(n as i32)))
            .ok_or_else(|| "The option of ReliableSite is missing.".into()),
        (HETZNER_CLOUD, "system") => Ok(Some(Source::System)),
        (HETZNER_CLOUD, "location") => Ok(Some(Source::Location)),
        (provider, what) => Err(format!("\"{provider} {what}\" is no known source.")),
    }
}

fn key_of(field: &Value, source: Option<&Source>) -> String {
    match source {
        Some(Source::Group(g)) => format!("group_{g}"),
        Some(Source::System) => "image".into(),
        Some(Source::Location) => "location".into(),
        None => some_text(field, "variable").or_else(|| some_text(field, "id")).unwrap_or_default(),
    }
}

fn is_after(field: &Value) -> bool {
    text(field, "when") == "after"
}

/// True for a field that uses any of the new keys. Only those are checked and cost something.
pub fn is_priced(field: &Value) -> bool {
    is_after(field)
        || ["choices", "price", "source"].iter().any(|k| field.get(k).is_some_and(|v| !v.is_null()))
}

/// What is wrong with the fields of a form, in the words of the editor.
pub fn check_fields(fields: &Value) -> Result<(), String> {
    let Some(fields) = fields.as_array() else { return Err("The form has no list of fields.".into()) };
    if fields.len() > MAX_FIELDS {
        return Err(format!("A form can have at most {MAX_FIELDS} fields."));
    }
    let mut keys = HashSet::new();
    for field in fields {
        if !is_priced(field) {
            keys.insert(key_of(field, None));
            continue;
        }
        let name = some_text(field, "label").unwrap_or_else(|| "A field without a name".into());
        let wrong = |what: String| format!("\"{name}\": {what}");
        if !matches!(text(field, "when"), "" | "before" | "after") {
            return Err(wrong("it can be asked before or after the payment.".into()));
        }
        let source = source_of(field).map_err(&wrong)?;
        let key = key_of(field, source.as_ref());
        if key.is_empty() {
            return Err(wrong("the variable name is missing.".into()));
        }
        if source.is_none() && TAKEN.contains(&key.as_str()) {
            return Err(wrong(format!("the variable name \"{key}\" is already used by the order itself.")));
        }
        if !keys.insert(key.clone()) {
            return Err(wrong(format!("the variable name \"{key}\" is used twice.")));
        }
        let kind = text(field, "type");
        let choices = list(field, "choices");
        if source.is_some() && kind != "select" {
            return Err(wrong("options of a provider need the type \"select\".".into()));
        }
        if kind == "select" {
            if choices.is_empty() {
                return Err(wrong("there is nothing to choose from.".into()));
            }
            if choices.len() > MAX_CHOICES {
                return Err(wrong(format!("at most {MAX_CHOICES} choices are possible.")));
            }
            let mut ids = HashSet::new();
            for c in choices {
                let id = text(c, "id");
                if id.is_empty() || text(c, "label").is_empty() {
                    return Err(wrong("every choice needs a name.".into()));
                }
                if !ids.insert(id) {
                    return Err(wrong(format!("the choice \"{id}\" is there twice.")));
                }
                Rule::read(c).map_err(&wrong)?;
            }
            let default = text(field, "default");
            if !default.is_empty() && !ids.contains(default) {
                return Err(wrong("the preselected choice does not exist any more.".into()));
            }
        } else if !choices.is_empty() {
            return Err(wrong("only a select can have choices.".into()));
        }
        if let Some(p) = field.get("price").filter(|p| !p.is_null()) {
            if !matches!(kind, "checkbox" | "number") {
                return Err(wrong("only a switch, a number or a choice can have a price.".into()));
            }
            let rule = Rule::read(p).map_err(&wrong)?;
            // Without limits one typo orders ten thousand addresses.
            if kind == "number" && rule != Rule::default() && !(number(field, "min").is_some_and(|m| m >= 0.0) && number(field, "max").is_some()) {
                return Err(wrong("a number with a price needs a smallest value of 0 or more and a largest value.".into()));
            }
        }
    }
    Ok(())
}

/// A form without what only staff may see, for places that show it as it is stored. Fields that
/// depend on the product are left out: `GET /orders/form/{product}` has those.
pub fn without_priced(fields: &Value) -> Value {
    Value::Array(fields.as_array().map(|f| f.iter().filter(|f| !is_priced(f)).cloned().collect()).unwrap_or_default())
}

/* ── A form for one product ─────────────────────────────────────────────────── */

/// One thing to choose, with its price.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Offer {
    pub id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_de: Option<String>,
    /// Net, with every payment.
    #[schema(value_type = String)]
    pub recurring: Decimal,
    /// Net, only once.
    #[schema(value_type = String)]
    pub once: Decimal,
}

/// A field as a customer gets it for one product and one billing cycle.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[schema(as = OrderField)]
pub struct Asked {
    pub key: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_de: Option<String>,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help_de: Option<String>,
    #[serde(default)]
    pub advanced: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub off: Option<String>,
    /// What a select offers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub choices: Vec<Offer>,
    /// What a switch costs while it is on, or one unit of a number, with every payment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub recurring: Option<Decimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub once: Option<Decimal>,
    /// Asked after the payment.
    #[serde(default)]
    pub after: bool,
    /// The option group of a dedicated server this belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<i32>,
    /// From a form of before: passed on as it is, and free.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unchecked: bool,
}

/// A form, made ready for one product.
#[derive(Debug, Clone)]
pub struct OrderForm {
    pub id: Uuid,
    pub name: String,
    pub fields: Vec<Asked>,
}

async fn stored(db: &PgPool, product: &Product) -> Result<Option<(Uuid, String, Value)>, ApiError> {
    let Some(id) = product.service_form_id else { return Ok(None) };
    Ok(sqlx::query_as("SELECT id, name, fields FROM service_forms WHERE id = $1").bind(id).fetch_optional(db).await?)
}

fn is_for(v: &Value, product: Uuid) -> bool {
    let only = list(v, "only");
    let product = product.to_string();
    only.is_empty() || only.iter().any(|id| id.as_str() == Some(product.as_str()))
}

fn months_of(cycle: OrderBillingCycle) -> u32 {
    match cycle {
        OrderBillingCycle::Monthly => 1,
        OrderBillingCycle::Quarterly => 3,
        OrderBillingCycle::Semiannually => 6,
        OrderBillingCycle::Annually => 12,
        OrderBillingCycle::Biennially => 24,
        OrderBillingCycle::Triennially => 36,
    }
}

/// How long one payment for a product lasts, in days. A dedicated server's cycle says it itself.
pub fn period_days(product: &Product) -> i64 {
    if product.billing_cycle == BillingCycle::Yearly { 365 } else { 30 }
}

/// The form of a product, with what this product really offers and in this billing cycle's prices.
/// `trial`: nothing is paid today, so whatever costs something once isn't offered.
pub async fn load(state: &AppState, product: &Product, cycle: Option<&str>, trial: bool) -> Result<Option<OrderForm>, ApiError> {
    let Some((id, name, fields)) = stored(&state.db, product).await? else { return Ok(None) };
    let cycle = cycle.and_then(OrderBillingCycle::from_str_loose).unwrap_or(OrderBillingCycle::Monthly);
    let months = match product.provider.as_str() {
        RELIABLESITE => months_of(cycle),
        _ if product.billing_cycle == BillingCycle::Yearly => 12,
        _ => 1,
    };

    let mut groups: Option<Vec<ReliableSiteConfigGroupView>> = None;
    let mut policy: Option<DedicatedPricingPolicy> = None;
    let mut out = Vec::new();
    for field in fields.as_array().map(Vec::as_slice).unwrap_or(&[]) {
        if !is_for(field, product.id) {
            continue;
        }
        let source = source_of(field).unwrap_or(None);
        let mut asked = Asked {
            key: key_of(field, source.as_ref()),
            label: text(field, "label").to_string(),
            label_de: some_text(field, "label_de"),
            kind: some_text(field, "type").unwrap_or_else(|| "text".into()),
            required: flag(field, "required"),
            default: some_text(field, "default"),
            help: some_text(field, "help"),
            help_de: some_text(field, "help_de"),
            advanced: flag(field, "advanced"),
            min: number(field, "min"),
            max: number(field, "max"),
            on: some_text(field, "on"),
            off: some_text(field, "off"),
            after: is_after(field),
            unchecked: !is_priced(field),
            ..Asked::default()
        };
        if asked.key.is_empty() {
            continue;
        }
        if asked.unchecked {
            let options = match field.get("options") {
                Some(Value::Array(o)) => o.iter().filter_map(Value::as_str).map(str::to_string).collect(),
                _ => text(field, "options").split(',').map(|o| o.trim().to_string()).filter(|o| !o.is_empty()).collect::<Vec<_>>(),
            };
            asked.choices = options.into_iter().map(|o| Offer { id: o.clone(), label: o, label_de: None, recurring: Decimal::ZERO, once: Decimal::ZERO }).collect();
            out.push(asked);
            continue;
        }

        if asked.kind == "select" {
            // What this product has of it. `None` means that everything on the form is there.
            let has: Option<Vec<String>> = match &source {
                None => None,
                Some(Source::Group(g)) => {
                    if product.provider != RELIABLESITE {
                        continue;
                    }
                    if groups.is_none() {
                        let server = reliablesite_catalog::load_server_for_product(&state.db, product).await?;
                        groups = Some(reliablesite_catalog::load_server_groups_with_addons(&state.db, server.product_id).await?);
                        policy = Some(reliablesite_catalog::load_pricing_policy(&state.db, &state.config).await);
                    }
                    let Some(group) = groups.iter().flatten().find(|x| x.group_id == *g) else { continue };
                    asked.group = Some(*g);
                    let (rules, policy) = (Rules::of_field(field), policy.unwrap_or_default());
                    asked.choices = list(field, "choices")
                        .iter()
                        .filter(|c| !flag(c, "hidden") && is_for(c, product.id))
                        .filter_map(|c| {
                            let addon = group.options.iter().find(|a| a.addon_id.to_string() == text(c, "id"))?;
                            let (recurring, once) = rules.price(addon, cycle, policy)?;
                            Some(Offer { id: addon.addon_id.to_string(), label: text(c, "label").to_string(), label_de: some_text(c, "label_de"), recurring, once })
                        })
                        .collect();
                    Some(Vec::new())
                }
                Some(what) => {
                    if product.provider != HETZNER_CLOUD {
                        continue;
                    }
                    let server_type = product.specs.get("server_type").and_then(Value::as_str).unwrap_or("");
                    if *what == Source::System {
                        let architecture = crate::servers::architecture_of(server_type);
                        Some(crate::servers::order_systems(state, architecture).await.into_iter().map(|s| s.id).collect())
                    } else {
                        // Not in the catalogue yet: then the form has to be right.
                        sqlx::query_scalar::<_, Vec<String>>(
                            "SELECT locations FROM provider_catalog WHERE provider = $1 AND LOWER(offer_id) = LOWER($2)",
                        )
                        .bind(HETZNER_CLOUD)
                        .bind(server_type)
                        .fetch_optional(&state.db)
                        .await?
                    }
                }
            };
            if asked.group.is_none() {
                asked.choices = list(field, "choices")
                    .iter()
                    .filter(|c| !flag(c, "hidden") && is_for(c, product.id))
                    .filter(|c| has.as_ref().is_none_or(|h| h.iter().any(|one| one == text(c, "id"))))
                    .map(|c| {
                        let (recurring, once) = Rule::read(c).unwrap_or_default().retail(months);
                        Offer { id: text(c, "id").to_string(), label: text(c, "label").to_string(), label_de: some_text(c, "label_de"), recurring, once }
                    })
                    .collect();
            }
            asked.choices.retain(|c| !trial || c.once <= Decimal::ZERO);
            if asked.choices.is_empty() {
                continue;
            }
            if !asked.choices.iter().any(|c| Some(&c.id) == asked.default.as_ref()) {
                asked.default = None;
            }
        } else if let Some(p) = field.get("price").filter(|p| !p.is_null()) {
            let (recurring, once) = Rule::read(p).unwrap_or_default().retail(months);
            if trial && once > Decimal::ZERO {
                continue;
            }
            asked.recurring = Some(recurring).filter(|r| *r > Decimal::ZERO);
            asked.once = Some(once).filter(|o| *o > Decimal::ZERO);
        }
        out.push(asked);
    }
    Ok(Some(OrderForm { id, name, fields: out }))
}

/* ── What the editor can take over ──────────────────────────────────────────── */

/// One choice of a provider, with what it costs us and what it would be sold for.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OfferedChoice {
    id: String,
    label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    label_de: Option<String>,
    /// Purchase price. Not known for systems and locations, which cost nothing extra.
    #[schema(value_type = Option<String>)]
    cost_monthly: Option<Decimal>,
    #[schema(value_type = Option<String>)]
    cost_once: Option<Decimal>,
    /// The price without one of the form's own: with the usual markup.
    #[schema(value_type = Option<String>)]
    monthly: Option<Decimal>,
    #[schema(value_type = Option<String>)]
    once: Option<Decimal>,
    /// The products that have it.
    products: Vec<Uuid>,
}

/// An option of a provider.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Offered {
    /// Goes into the field as it is.
    #[schema(value_type = Object)]
    source: Value,
    label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    label_de: Option<String>,
    required: bool,
    /// Few people change it, so it starts under the further options.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    advanced: bool,
    choices: Vec<OfferedChoice>,
    products: Vec<Uuid>,
}

/// ReliableSite's names for its options, in words that say more: English, German, and whether few people
/// change it. The website has the same names for servers without a form (`serverParts.ts`).
fn group_words(name: &str) -> (&str, Option<&'static str>, bool) {
    const KNOWN: [(&str, &str, &str, bool); 13] = [
        ("operating system", "System", "Betriebssystem", false),
        ("memory", "Memory", "Arbeitsspeicher", false),
        ("bandwidth", "Bandwidth", "Bandbreite", false),
        ("graphics", "Graphics card", "Grafikkarte", false),
        ("crypto", "Crypto mining or staking", "Krypto-Mining oder Staking", true),
        ("total ips", "IP addresses", "IP-Adressen", true),
        ("port speed", "Port speed", "Port-Geschwindigkeit", true),
        ("ddos", "DDoS protection", "DDoS-Schutz", true),
        ("ftp backup", "FTP backup space", "FTP-Backup-Speicher", true),
        ("server management", "Server management", "Server-Verwaltung", true),
        ("control panel", "Control panel", "Verwaltungsoberfläche", true),
        ("kvm access", "KVM access", "KVM-Zugriff", true),
        ("microsoft sql server", "Microsoft SQL Server", "Microsoft SQL Server", true),
    ];
    let low = name.to_lowercase();
    KNOWN.iter().find(|(start, ..)| low.starts_with(start)).map_or((name, None, true), |(_, en, de, advanced)| (en, Some(de), *advanced))
}

/// Hetzner's locations. An unknown one keeps its short name.
fn city(location: &str) -> (&str, Option<&str>) {
    match location {
        "fsn1" => ("Falkenstein, Germany", Some("Falkenstein, Deutschland")),
        "nbg1" => ("Nuremberg, Germany", Some("Nürnberg, Deutschland")),
        "hel1" => ("Helsinki, Finland", Some("Helsinki, Finnland")),
        "ash" => ("Ashburn, USA", None),
        "hil" => ("Hillsboro, USA", None),
        "sin" => ("Singapore", Some("Singapur")),
        other => (other, None),
    }
}

pub async fn offered(state: &AppState, products: &[Product]) -> Result<Vec<Offered>, ApiError> {
    let policy = reliablesite_catalog::load_pricing_policy(&state.db, &state.config).await;
    // Not rounded to cents: CAMOS adds a markup to it and has to arrive at the price of the order.
    let cost = |usd: Decimal| (usd.max(Decimal::ZERO) * policy.usd_to_eur_rate).round_dp(4);
    let mut out: Vec<Offered> = Vec::new();
    let mut systems: HashMap<&str, Vec<(String, String)>> = HashMap::new();
    let mut add = |source: Value, (label, label_de, advanced): (&str, Option<&str>, bool), required: bool, product: Uuid, choices: Vec<OfferedChoice>| {
        if choices.is_empty() {
            return;
        }
        let i = out.iter().position(|o| o.source == source).unwrap_or_else(|| {
            out.push(Offered { source, label: label.into(), label_de: label_de.map(str::to_string), required, advanced, choices: Vec::new(), products: Vec::new() });
            out.len() - 1
        });
        let o = &mut out[i];
        o.products.push(product);
        for mut c in choices {
            match o.choices.iter_mut().find(|have| have.id == c.id) {
                Some(have) => have.products.push(product),
                None => {
                    c.products.push(product);
                    o.choices.push(c);
                }
            }
        }
    };
    let free = |id: &str, label: &str, label_de: Option<&str>| OfferedChoice {
        id: id.into(),
        label: label.into(),
        label_de: label_de.map(str::to_string),
        cost_monthly: None,
        cost_once: None,
        monthly: None,
        once: None,
        products: Vec::new(),
    };
    for p in products {
        match p.provider.as_str() {
            RELIABLESITE => {
                let Ok(server) = reliablesite_catalog::load_server_for_product(&state.db, p).await else { continue };
                for g in reliablesite_catalog::load_server_groups_with_addons(&state.db, server.product_id).await? {
                    let choices = g
                        .options
                        .iter()
                        .map(|a| OfferedChoice {
                            cost_monthly: Some(cost(a.recurring_1_month)),
                            cost_once: Some(cost(a.setup_1_month)),
                            monthly: Some(reliablesite_catalog::convert_usd_to_retail_eur(a.recurring_1_month, policy)),
                            once: Some(reliablesite_catalog::convert_usd_to_retail_eur(a.setup_1_month, policy)),
                            ..free(&a.addon_id.to_string(), &a.addon_description, None)
                        })
                        .collect();
                    add(json!({ "provider": RELIABLESITE, "group": g.group_id }), group_words(&g.description), g.required, p.id, choices);
                }
            }
            HETZNER_CLOUD => {
                let server_type = p.specs.get("server_type").and_then(Value::as_str).unwrap_or("");
                let architecture = crate::servers::architecture_of(server_type);
                if !systems.contains_key(architecture) {
                    let list = crate::servers::order_systems(state, architecture).await;
                    systems.insert(architecture, list.into_iter().map(|s| (s.id, s.name)).collect());
                }
                let choices = systems[architecture].iter().map(|(id, name)| free(id, name, None)).collect();
                add(json!({ "provider": HETZNER_CLOUD, "what": "system" }), ("Operating system", Some("Betriebssystem"), false), true, p.id, choices);
                let locations: Option<Vec<String>> =
                    sqlx::query_scalar("SELECT locations FROM provider_catalog WHERE provider = $1 AND LOWER(offer_id) = LOWER($2)")
                        .bind(HETZNER_CLOUD)
                        .bind(server_type)
                        .fetch_optional(&state.db)
                        .await?;
                let choices = locations.unwrap_or_default().iter().map(|l| free(l, city(l).0, city(l).1)).collect();
                add(json!({ "provider": HETZNER_CLOUD, "what": "location" }), ("Location", Some("Standort"), false), true, p.id, choices);
            }
            _ => {}
        }
    }
    Ok(out)
}

/* ── Answers ────────────────────────────────────────────────────────────────── */

/// An answer with its price, as it is kept with the order.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Answer {
    pub key: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_de: Option<String>,
    pub value: String,
    /// The answer in words, where it differs from the value.
    pub shown: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shown_de: Option<String>,
    #[schema(value_type = String)]
    pub recurring: Decimal,
    #[schema(value_type = String)]
    pub once: Decimal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<i32>,
}

impl Answer {
    pub fn total(&self) -> Decimal {
        (self.recurring + self.once).round_dp(2)
    }

    pub fn line(&self) -> String {
        if self.shown.is_empty() { self.label.clone() } else { format!("{}: {}", self.label, self.shown) }
    }
}

fn raw_text(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

/// Checks one answer and works out its price. `None`: nothing was said, and nothing had to be.
fn answer(f: &Asked, given: Option<&Value>) -> Result<Option<Answer>, ApiError> {
    let wrong = |what: &str| ApiError::BadRequest(format!("{}: {what}", f.label));
    let mut value = raw_text(given);
    if value.is_empty() {
        value = f.default.clone().unwrap_or_default();
    }
    let on = f.on.as_deref().unwrap_or("true");
    let mut said = Answer {
        key: f.key.clone(),
        label: f.label.clone(),
        label_de: f.label_de.clone(),
        value: value.clone(),
        shown: value.clone(),
        shown_de: None,
        recurring: Decimal::ZERO,
        once: Decimal::ZERO,
        group: f.group,
    };
    if f.kind == "checkbox" {
        let is_on = value == on || (f.on.is_none() && value == "1");
        let off = f.off.as_deref().unwrap_or("false");
        said.value = if is_on { on } else { off }.to_string();
        (said.shown, said.shown_de) = if is_on { ("Yes".into(), Some("Ja".into())) } else { ("No".into(), Some("Nein".into())) };
        if is_on {
            said.recurring = f.recurring.unwrap_or_default();
            said.once = f.once.unwrap_or_default();
        }
        return Ok(Some(said));
    }
    if value.is_empty() {
        return if f.required { Err(wrong("Please choose or enter something.")) } else { Ok(None) };
    }
    if value.len() > MAX_TEXT {
        return Err(wrong("This is too long."));
    }
    match f.kind.as_str() {
        "select" => {
            let c = f.choices.iter().find(|c| c.id == value).ok_or_else(|| wrong("This choice is not available."))?;
            said.shown = c.label.clone();
            said.shown_de = c.label_de.clone();
            said.recurring = c.recurring;
            said.once = c.once;
        }
        "number" => {
            let n: Decimal = value.parse().map_err(|_| wrong("Please enter a number."))?;
            let limit = |l: Option<f64>| l.and_then(|l| Decimal::try_from(l).ok());
            if limit(f.min).is_some_and(|m| n < m) || limit(f.max).is_some_and(|m| n > m) {
                return Err(wrong("This number is outside the allowed range."));
            }
            let priced = f.recurring.is_some() || f.once.is_some();
            if priced && (n.fract() != Decimal::ZERO || n < Decimal::ZERO) {
                return Err(wrong("Please enter a whole number."));
            }
            said.recurring = (f.recurring.unwrap_or_default() * n).round_dp(2);
            said.once = (f.once.unwrap_or_default() * n).round_dp(2);
        }
        "password" => said.shown = "••••••".into(),
        _ => {}
    }
    Ok(Some(said))
}

fn answers(fields: &[&Asked], given: Option<&Value>) -> Result<Vec<Answer>, ApiError> {
    let mut out = Vec::new();
    for f in fields {
        out.extend(answer(f, given.and_then(|g| g.get(&f.key)))?);
    }
    Ok(out)
}

/// What an order pays for its answers, and what is still to be asked.
#[derive(Debug, Clone, Default)]
pub struct Priced {
    pub answers: Vec<Answer>,
    pub open: Vec<Asked>,
    pub recurring: Decimal,
    pub once: Decimal,
    form: Option<(Uuid, String)>,
}

impl Priced {
    /// The options of a dedicated server are priced with the server: [`Rules`].
    pub fn of(form: Option<OrderForm>, config: Option<&Value>) -> Result<Self, ApiError> {
        let Some(form) = form else { return Ok(Self::default()) };
        let now: Vec<&Asked> = form.fields.iter().filter(|f| !f.unchecked && !f.after && f.group.is_none()).collect();
        let answers = answers(&now, config)?;
        Ok(Self {
            recurring: answers.iter().map(|a| a.recurring).sum(),
            once: answers.iter().map(|a| a.once).sum(),
            answers,
            open: form.fields.iter().filter(|f| f.after).cloned().collect(),
            form: Some((form.id, form.name)),
        })
    }

    /// For a preview: a question that is still open costs nothing yet.
    pub fn so_far(form: Option<OrderForm>, config: Option<&Value>) -> Result<Self, ApiError> {
        let form = form.map(|mut f| {
            f.fields.iter_mut().for_each(|a| a.required = false);
            f
        });
        Self::of(form, config)
    }

    pub fn waits(&self) -> bool {
        !self.open.is_empty()
    }

    /// Kept with the order. Nothing is kept for an order without such a form.
    pub fn record(&self) -> Option<Value> {
        let (id, name) = self.form.as_ref()?;
        if self.answers.is_empty() && self.open.is_empty() {
            return None;
        }
        Some(json!({ "form_id": id, "name": name, "answers": self.answers, "open": self.open, "recurring": self.recurring }))
    }

    /// Writes the checked answers over whatever the browser sent for them.
    pub fn write_to(&self, config: &mut Map<String, Value>) {
        for a in &self.answers {
            config.insert(a.key.clone(), json!(a.value));
        }
    }
}

/// The lines of an order's invoice: the plan or the server with its options, then every answer that
/// costs something. Together they are the amount before a discount.
pub fn invoice_lines(
    plan: &str,
    recurring: Decimal,
    setup: Decimal,
    server: Option<&reliablesite_catalog::ReliableSiteQuote>,
    extras: &Priced,
) -> Vec<(String, Decimal)> {
    let mut lines = Vec::new();
    match server {
        Some(quote) => {
            for (i, item) in quote.line_items.iter().enumerate() {
                let total = (item.recurring + item.setup_fee).round_dp(2);
                if i == 0 || total > Decimal::ZERO {
                    let name = if item.addon_id.is_none() { item.label.clone() } else { format!("{}: {}", item.group_name, item.label) };
                    lines.push((name, total));
                }
            }
        }
        None => {
            lines.push((plan.to_string(), recurring.max(Decimal::ZERO).round_dp(2)));
            if setup > Decimal::ZERO {
                lines.push((format!("{plan} (Setup Fee)"), setup.round_dp(2)));
            }
        }
    }
    lines.extend(extras.answers.iter().filter(|a| a.total() > Decimal::ZERO).map(|a| (a.line(), a.total())));
    lines
}

/// The names of what is asked, for a sentence.
pub fn names(open: &[Asked]) -> String {
    open.iter().map(|f| f.label.as_str()).collect::<Vec<_>>().join(", ")
}

/// Holds a new order's setup job until the answers are there.
pub fn hold(payload: &mut Value) {
    if let Some(p) = payload.as_object_mut() {
        p.insert("waiting_for".into(), json!(WAITING));
    }
}

/* ── After the payment ──────────────────────────────────────────────────────── */

#[derive(Debug, Serialize, ToSchema)]
pub struct Submitted {
    /// `setup`: the service is being set up. `invoice`: that starts once the invoice is paid.
    pub next: String,
    pub invoice_id: Option<Uuid>,
}

#[derive(sqlx::FromRow)]
struct Waiting {
    status: String,
    is_trial: bool,
    config: Value,
    name: String,
}

/// Takes the answers a customer gives after paying. Free ones start the setup at once. If they
/// cost something, an invoice is made, and the setup starts when it is paid.
pub async fn submit(state: &AppState, customer: Uuid, service: Uuid, given: &Value) -> Result<Submitted, ApiError> {
    let tax = reliablesite_catalog::load_tax_policy(&state.db, &state.config).await;
    let mut tx = state.db.begin().await?;
    let s: Waiting = sqlx::query_as("SELECT status::text AS status, is_trial, config, name FROM services WHERE id = $1 AND customer_id = $2 FOR UPDATE")
        .bind(service)
        .bind(customer)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::NotFound("service not found".into()))?;
    let kept = s.config.get("order_form").cloned().unwrap_or(Value::Null);
    let open: Vec<Asked> = serde_json::from_value(kept.get("open").cloned().unwrap_or(json!([]))).unwrap_or_default();
    if s.status != "pending" || open.is_empty() {
        return Err(ApiError::BadRequest("Nothing is missing for this order any more.".into()));
    }
    // An invoice that support has voided makes room for another answer.
    if let Some(invoice) = kept.get("invoice_id").and_then(Value::as_str).and_then(|i| Uuid::parse_str(i).ok()) {
        let status: Option<String> = sqlx::query_scalar("SELECT status::text FROM invoices WHERE id = $1").bind(invoice).fetch_optional(&mut *tx).await?;
        if status.is_some_and(|s| s != "void") {
            return Err(ApiError::BadRequest("You have already answered this. Please pay the invoice, or write to support to change something.".into()));
        }
    }

    let said = answers(&open.iter().collect::<Vec<_>>(), Some(given))?;
    let due: Decimal = said.iter().map(Answer::total).sum();

    let mut config = s.config.clone();
    let mut form = kept.as_object().cloned().unwrap_or_default();
    form.insert("pending".into(), json!(said));
    if due > Decimal::ZERO && !s.is_trial {
        let invoice = extra_invoice(&mut tx, customer, service, &s.name, &said, tax.rate_percent).await?;
        form.insert("invoice_id".into(), json!(invoice));
        config["order_form"] = Value::Object(form);
        sqlx::query("UPDATE services SET config = $1, order_state_note = 'Setup starts once the invoice for your options is paid.', updated_at = now() WHERE id = $2").bind(&config).bind(service).execute(&mut *tx).await?;
        tx.commit().await?;
        crate::mailer::spawn_new_invoice_notification(state.clone(), invoice);
        return Ok(Submitted { next: "invoice".into(), invoice_id: Some(invoice) });
    }
    config["order_form"] = Value::Object(form);
    sqlx::query("UPDATE services SET config = $1 WHERE id = $2").bind(&config).bind(service).execute(&mut *tx).await?;
    start_setup(&mut tx, service).await?;
    tx.commit().await?;
    Ok(Submitted { next: "setup".into(), invoice_id: None })
}

async fn extra_invoice(
    tx: &mut Transaction<'_, Postgres>,
    customer: Uuid,
    service: Uuid,
    name: &str,
    said: &[Answer],
    rate: Decimal,
) -> Result<Uuid, ApiError> {
    let net: Decimal = said.iter().map(Answer::total).sum();
    let (subtotal, tax, total, _) = crate::routes::storefront::orders::compute_order_totals_with_rate(net, rate);
    let id = Uuid::now_v7();
    let seq: i64 = sqlx::query_scalar("SELECT nextval('invoice_number_seq')").fetch_one(&mut **tx).await?;
    let today = chrono::Utc::now();
    sqlx::query(
        "INSERT INTO invoices (id, invoice_number, customer_id, status, subtotal, tax_rate, tax_amount, total, issue_date, due_date, notes)
         VALUES ($1, $2, $3, 'pending', $4, $5, $6, $7, $8, $8 + 14, $9)",
    )
    .bind(id)
    .bind(format!("INV-{}-{:06}", today.format("%Y%m"), seq))
    .bind(customer)
    .bind(subtotal)
    .bind(rate)
    .bind(tax)
    .bind(total)
    .bind(today.date_naive())
    .bind(format!("Options for {name}"))
    .execute(&mut **tx)
    .await?;
    vaultscope_db::billing::keep_address(&mut **tx, id).await?;
    for (i, a) in said.iter().filter(|a| a.total() > Decimal::ZERO).enumerate() {
        sqlx::query(
            "INSERT INTO invoice_line_items (id, invoice_id, description, quantity, unit_price, total, service_id, sort_order)
             VALUES ($1, $2, $3, 1, $4, $4, $5, $6)",
        )
        .bind(Uuid::now_v7())
        .bind(id)
        .bind(a.line())
        .bind(a.total())
        .bind(service)
        .bind(i as i32)
        .execute(&mut **tx)
        .await?;
    }
    Ok(id)
}

/// Puts the answers into the order and lets its setup begin. The time already paid for starts
/// now, so waiting for an answer costs the customer nothing. Does nothing the second time.
async fn start_setup(tx: &mut Transaction<'_, Postgres>, service: Uuid) -> Result<bool, ApiError> {
    let Some((mut config, provider, trial)): Option<(Value, String, bool)> = sqlx::query_as(
        "SELECT s.config, p.provider, s.is_trial FROM services s JOIN products p ON p.id = s.product_id
         WHERE s.id = $1 AND s.status = 'pending' FOR UPDATE OF s",
    )
    .bind(service)
    .fetch_optional(&mut **tx)
    .await?
    else {
        return Ok(false);
    };
    let job: Option<(Uuid, Value)> = sqlx::query_as(
        "SELECT id, request_payload FROM jobs WHERE service_id = $1 AND task = 'provision' AND status = 'queued'
           AND request_payload->>'waiting_for' = $2 FOR UPDATE",
    )
    .bind(service)
    .bind(WAITING)
    .fetch_optional(&mut **tx)
    .await?;
    let Some((job, mut payload)) = job else { return Ok(false) };

    let mut form = config.get("order_form").and_then(Value::as_object).cloned().unwrap_or_default();
    let said: Vec<Answer> = serde_json::from_value(form.remove("pending").unwrap_or(json!([]))).unwrap_or_default();
    let recurring: Decimal = said.iter().map(|a| a.recurring).sum();
    put_answers(&said, &mut config, &mut payload);

    let mut all = form.get("answers").and_then(Value::as_array).cloned().unwrap_or_default();
    all.extend(said.iter().map(|a| json!(a)));
    form.insert("answers".into(), Value::Array(all));
    form.insert("open".into(), json!([]));
    let before: Decimal = raw_text(form.get("recurring")).parse().unwrap_or_default();
    form.insert("recurring".into(), json!(before + recurring));
    config["order_form"] = Value::Object(form);

    sqlx::query("UPDATE jobs SET request_payload = $1, scheduled_at = now() WHERE id = $2").bind(&payload).bind(job).execute(&mut **tx).await?;
    sqlx::query(
        "UPDATE services SET config = $1, price = price + $2, order_state = 'provisioning', order_state_note = $3, order_state_updated_at = now(),
                next_due = next_due + (now() - created_at), trial_ends_at = trial_ends_at + (now() - created_at), updated_at = now()
         WHERE id = $4",
    )
    .bind(&config)
    // A trial is free. What it costs afterwards is added when it ends.
    .bind(if trial { Decimal::ZERO } else { recurring })
    .bind((provider == RELIABLESITE).then_some("Queued for dedicated hardware provisioning (regularly up to 7 business days after payment)."))
    .bind(service)
    .execute(&mut **tx)
    .await?;
    Ok(true)
}

/// The answers, where the setup looks for them.
fn put_answers(said: &[Answer], config: &mut Value, payload: &mut Value) {
    if let Some(p) = payload.as_object_mut() {
        p.remove("waiting_for");
    }
    let mut lines = Vec::new();
    for a in said {
        if let Some(g) = a.group {
            let id: u32 = a.value.parse().unwrap_or_default();
            for options in [config.pointer_mut("/config_options"), payload.pointer_mut("/extra/config_options")].into_iter().flatten() {
                if let Some(o) = options.as_object_mut() {
                    o.insert(g.to_string(), json!(id));
                }
            }
            lines.push(json!({ "group_id": g, "group_name": a.label, "group_name_de": a.label_de, "addon_id": id, "label": a.shown, "label_de": a.shown_de, "recurring": a.recurring, "setup_fee": a.once }));
            continue;
        }
        if let Some(c) = config.as_object_mut() {
            c.insert(a.key.clone(), json!(a.value));
        }
        if let Some(extra) = payload.pointer_mut("/extra").and_then(Value::as_object_mut) {
            let inner = extra.entry("config").or_insert_with(|| json!({}));
            if inner.is_null() {
                *inner = json!({});
            }
            if let Some(c) = inner.as_object_mut() {
                c.insert(a.key.clone(), json!(a.value));
            }
        }
        if matches!(a.key.as_str(), "image" | "location") {
            payload[a.key.as_str()] = json!(a.value);
        }
    }
    if !lines.is_empty() {
        match config.get_mut("quote_line_items").and_then(Value::as_array_mut) {
            Some(items) => items.extend(lines),
            None => config["quote_line_items"] = Value::Array(lines),
        }
    }
}

/// Starts the setup of the order whose extra invoice was just paid.
///
/// Runs in a savepoint: a failure here is logged and never rolls back the payment itself.
pub async fn after_invoice_paid(tx: &mut Transaction<'_, Postgres>, invoice: Uuid) {
    use sqlx::Acquire;
    let Ok(mut sp) = tx.begin().await else { return };
    let done: Result<(), ApiError> = async {
        let services: Vec<Uuid> = sqlx::query_scalar(
            "SELECT s.id FROM services s
             WHERE s.id IN (SELECT service_id FROM invoice_line_items WHERE invoice_id = $1 AND service_id IS NOT NULL)
               AND s.status = 'pending' AND s.config->'order_form'->>'invoice_id' = $2
               AND EXISTS (SELECT 1 FROM invoices WHERE id = $1 AND status = 'paid')",
        )
        .bind(invoice)
        .bind(invoice.to_string())
        .fetch_all(&mut *sp)
        .await?;
        for s in services {
            if start_setup(&mut sp, s).await? {
                tracing::info!(%invoice, service_id = %s, "setup started: the options are paid");
            }
        }
        Ok(())
    }
    .await;
    match done {
        Ok(()) => {
            if let Err(e) = sp.commit().await {
                tracing::error!(%invoice, error = %e, "could not commit the start of a setup");
            }
        }
        Err(e) => tracing::error!(%invoice, error = ?e, "could not start the setup after its options were paid"),
    }
}

/// An order that ends before its setup owes nothing for the options. An invoice whose payment has
/// begun stays, so that no money arrives for a void one.
pub async fn void_open_invoice(db: &PgPool, service: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE invoices i SET status = 'void', updated_at = now() FROM services s
         WHERE s.id = $1 AND s.config->'order_form'->>'invoice_id' = i.id::text AND s.provider_resource_id = ''
           AND i.status IN ('pending', 'overdue') AND i.stripe_payment_intent_id IS NULL",
    )
    .bind(service)
    .execute(db)
    .await
    .map(|_| ())
}

/* ── Dedicated servers of ReliableSite ──────────────────────────────────────── */

struct AddonRule {
    label: String,
    label_de: Option<String>,
    rule: Rule,
}

/// What a form says about one group of options: names, order, what is offered, and prices.
pub struct Rules {
    label: String,
    label_de: Option<String>,
    help: Option<String>,
    help_de: Option<String>,
    advanced: bool,
    after: bool,
    required: bool,
    default: Option<i32>,
    order: Vec<i32>,
    addons: HashMap<i32, AddonRule>,
}

impl Rules {
    fn of_field(field: &Value) -> Self {
        let mut rules = Self {
            label: text(field, "label").to_string(),
            label_de: some_text(field, "label_de"),
            help: some_text(field, "help"),
            help_de: some_text(field, "help_de"),
            advanced: flag(field, "advanced"),
            after: is_after(field),
            required: flag(field, "required"),
            default: text(field, "default").parse().ok(),
            order: Vec::new(),
            addons: HashMap::new(),
        };
        for c in list(field, "choices").iter().filter(|c| !flag(c, "hidden")) {
            let Ok(id) = text(c, "id").parse::<i32>() else { continue };
            rules.order.push(id);
            rules.addons.insert(id, AddonRule { label: text(c, "label").to_string(), label_de: some_text(c, "label_de"), rule: Rule::read(c).unwrap_or_default() });
        }
        rules
    }

    /// `None` when the option can't be had in this billing cycle.
    fn price(&self, addon: &ReliableSiteAddon, cycle: OrderBillingCycle, policy: DedicatedPricingPolicy) -> Option<(Decimal, Decimal)> {
        let cost = reliablesite_catalog::addon_recurring_for_cycle(addon, cycle)?;
        let cost_once = reliablesite_catalog::addon_setup_for_cycle(addon, cycle);
        let rule = self.addons.get(&addon.addon_id).map(|a| &a.rule);
        let policy = match rule.and_then(|r| r.markup) {
            Some(markup_percent) => DedicatedPricingPolicy { markup_percent, ..policy },
            None => policy,
        };
        let fixed = rule.filter(|r| r.markup.is_none());
        let recurring = fixed
            .and_then(|r| r.monthly)
            .map(|m| (m * Decimal::from(months_of(cycle))).round_dp(2))
            .unwrap_or_else(|| reliablesite_catalog::convert_usd_to_retail_eur(cost, policy));
        let once = fixed
            .and_then(|r| r.once)
            .map(|o| o.round_dp(2))
            .unwrap_or_else(|| reliablesite_catalog::convert_usd_to_retail_eur(cost_once, policy));
        Some((recurring, once))
    }
}

/// The rules of a product's form for its groups. Groups without one stay as ReliableSite has them.
#[derive(Default)]
pub struct GroupRules {
    by_group: HashMap<i32, Rules>,
    /// The groups in the order of the form.
    order: Vec<i32>,
}

/// What a form says about a group, for the order page.
#[derive(Default)]
pub struct GroupWords {
    pub label_de: Option<String>,
    pub help: Option<String>,
    pub help_de: Option<String>,
    /// `None` without a form: then the page decides what stands first.
    pub advanced: Option<bool>,
}

impl GroupRules {
    pub async fn load(db: &PgPool, product: &Product) -> Result<Self, ApiError> {
        let Some((_, _, fields)) = stored(db, product).await? else { return Ok(Self::default()) };
        let mut out = Self::default();
        for f in fields.as_array().map(Vec::as_slice).unwrap_or(&[]).iter().filter(|f| is_for(f, product.id)) {
            if let Ok(Some(Source::Group(g))) = source_of(f) {
                let mut f = f.clone();
                if let Some(c) = f.get_mut("choices").and_then(Value::as_array_mut) {
                    c.retain(|c| is_for(c, product.id));
                }
                out.by_group.insert(g, Rules::of_field(&f));
                out.order.push(g);
            }
        }
        Ok(out)
    }

    /// The groups as this product offers them before the payment.
    pub fn apply(&self, groups: Vec<ReliableSiteConfigGroupView>) -> Vec<ReliableSiteConfigGroupView> {
        let mut groups: Vec<_> = groups
            .into_iter()
            .filter_map(|mut g| {
                let Some(r) = self.by_group.get(&g.group_id) else { return Some(g) };
                if r.after {
                    return None;
                }
                g.description = r.label.clone();
                g.required = g.required || r.required;
                g.options.retain(|o| r.addons.contains_key(&o.addon_id));
                g.options.sort_by_key(|o| r.order.iter().position(|id| *id == o.addon_id));
                for o in &mut g.options {
                    if let Some(a) = r.addons.get(&o.addon_id) {
                        o.addon_description = a.label.clone();
                    }
                }
                (!g.options.is_empty()).then_some(g)
            })
            .collect();
        groups.sort_by_key(|g| self.order.iter().position(|id| *id == g.group_id).unwrap_or(usize::MAX));
        groups
    }

    /// The choice staff preselected, if this product has it.
    pub fn default_of(&self, g: &ReliableSiteConfigGroupView) -> Option<i32> {
        self.by_group.get(&g.group_id)?.default.filter(|d| g.options.iter().any(|o| o.addon_id == *d))
    }

    pub fn words(&self, group: i32) -> GroupWords {
        self.by_group.get(&group).map_or_else(GroupWords::default, |r| GroupWords {
            label_de: r.label_de.clone(),
            help: r.help.clone(),
            help_de: r.help_de.clone(),
            advanced: Some(r.advanced),
        })
    }

    pub fn addon_de(&self, group: i32, addon: i32) -> Option<String> {
        self.by_group.get(&group)?.addons.get(&addon)?.label_de.clone()
    }

    pub fn price(&self, addon: &ReliableSiteAddon, cycle: OrderBillingCycle, policy: DedicatedPricingPolicy) -> Option<(Decimal, Decimal)> {
        match self.by_group.get(&addon.group_id) {
            Some(r) => r.price(addon, cycle, policy),
            None => {
                let cost = reliablesite_catalog::addon_recurring_for_cycle(addon, cycle)?;
                let once = reliablesite_catalog::addon_setup_for_cycle(addon, cycle);
                Some((reliablesite_catalog::convert_usd_to_retail_eur(cost, policy), reliablesite_catalog::convert_usd_to_retail_eur(once, policy)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Decimal {
        s.parse().unwrap()
    }

    fn uplink(extra: Value) -> Value {
        let mut f = json!({
            "id": "1", "label": "Uplink", "variable": "uplink", "type": "select", "required": true,
            "choices": [{ "id": "1g", "label": "1 Gbit/s" }, { "id": "10g", "label": "10 Gbit/s", "monthly": "39.00", "once": "10" }]
        });
        for (k, v) in extra.as_object().unwrap() {
            f[k] = v.clone();
        }
        f
    }

    fn asked(kind: &str) -> Asked {
        Asked { key: "k".into(), label: "K".into(), kind: kind.into(), ..Asked::default() }
    }

    #[test]
    fn a_form_from_before_is_not_checked() {
        let old = json!([{ "id": "1", "label": "Hostname", "variable": "", "type": "select", "options": "", "required": true }]);
        assert!(check_fields(&old).is_ok());
        assert_eq!(without_priced(&old), old);
    }

    #[test]
    fn options_of_the_provider_get_better_names() {
        assert_eq!(group_words("Total IPs (Port 25 Blocked)"), ("IP addresses", Some("IP-Adressen"), true));
        assert_eq!(group_words("Memory"), ("Memory", Some("Arbeitsspeicher"), false));
        assert_eq!(group_words("Rack colour"), ("Rack colour", None, true));
    }

    #[test]
    fn mistakes_are_named() {
        let of = |f: Value| check_fields(&json!([f])).unwrap_err();
        assert!(check_fields(&json!([uplink(json!({}))])).is_ok());
        assert!(of(uplink(json!({ "choices": [] }))).contains("nothing to choose"));
        assert!(of(uplink(json!({ "choices": [{ "id": "a", "label": "A", "monthly": "-1" }] }))).contains("between 0"));
        assert!(of(uplink(json!({ "choices": [{ "id": "a", "label": "A" }, { "id": "a", "label": "B" }] }))).contains("twice"));
        assert!(of(uplink(json!({ "default": "gone" }))).contains("does not exist"));
        assert!(of(uplink(json!({ "variable": "env" }))).contains("already used"));
        assert!(of(uplink(json!({ "when": "sometime" }))).contains("before or after"));
        assert!(of(json!({ "label": "IPs", "variable": "ips", "type": "number", "price": { "monthly": "2" } })).contains("largest"));
        assert!(check_fields(&json!([uplink(json!({})), uplink(json!({}))])).unwrap_err().contains("twice"));
    }

    #[test]
    fn prices_are_fixed_or_a_markup() {
        let fixed = Rule::read(&json!({ "monthly": "4,50", "once": 9 })).unwrap();
        assert_eq!(fixed.retail(1), (d("4.50"), d("9")));
        assert_eq!(fixed.retail(12), (d("54.00"), d("9")));
        let markup = Rule::read(&json!({ "markup": "20", "cost_monthly": "10", "cost_once": "5", "monthly": "1" })).unwrap();
        assert_eq!(markup.retail(1), (d("12.00"), d("6.00")));
    }

    #[test]
    fn answers_are_checked_and_priced() {
        let mut s = asked("select");
        s.required = true;
        s.choices = vec![
            Offer { id: "a".into(), label: "A".into(), label_de: None, recurring: Decimal::ZERO, once: Decimal::ZERO },
            Offer { id: "b".into(), label: "B".into(), label_de: None, recurring: d("5"), once: d("1") },
        ];
        assert!(answer(&s, None).is_err(), "nothing chosen");
        assert!(answer(&s, Some(&json!("c"))).is_err(), "made up");
        let b = answer(&s, Some(&json!("b"))).unwrap().unwrap();
        assert_eq!((b.total(), b.line()), (d("6"), "K: B".to_string()));

        let mut n = asked("number");
        (n.min, n.max, n.recurring) = (Some(0.0), Some(8.0), Some(d("1.70")));
        assert_eq!(answer(&n, Some(&json!("3"))).unwrap().unwrap().recurring, d("5.10"));
        for bad in ["-1", "9", "1.5", "x"] {
            assert!(answer(&n, Some(&json!(bad))).is_err(), "{bad}");
        }

        let mut c = asked("checkbox");
        c.recurring = Some(d("3"));
        assert_eq!(answer(&c, Some(&json!("true"))).unwrap().unwrap().recurring, d("3"));
        assert_eq!(answer(&c, None).unwrap().unwrap().recurring, Decimal::ZERO);
        assert_eq!(answer(&asked("password"), Some(&json!("geheim"))).unwrap().unwrap().shown, "••••••");
    }

    #[test]
    fn the_invoice_lists_the_plan_and_every_paid_answer() {
        let said = |label: &str, recurring: &str, once: &str| Answer { key: "k".into(), label: label.into(), label_de: None, value: "v".into(), shown: "V".into(), shown_de: None, recurring: d(recurring), once: d(once), group: None };
        let extras = Priced { answers: vec![said("Uplink", "6", "3"), said("Location", "0", "0")], recurring: d("6"), once: d("3"), ..Priced::default() };
        let lines = invoice_lines("VPS", d("10"), d("5"), None, &extras);
        assert_eq!(lines, [("VPS".to_string(), d("10")), ("VPS (Setup Fee)".to_string(), d("5")), ("Uplink: V".to_string(), d("9"))]);
        let sum: Decimal = lines.iter().map(|l| l.1).sum();
        assert_eq!(sum, d("10") + d("5") + extras.recurring + extras.once);
        assert_eq!(invoice_lines("VPS", d("10"), d("0"), None, &Priced::default()).len(), 1);
    }

    #[test]
    fn late_answers_reach_the_setup() {
        let mut config = json!({ "config_options": { "1": 2 }, "quote_line_items": [] });
        let mut payload = json!({ "waiting_for": "details", "image": "old", "extra": { "config": null, "config_options": { "1": 2 } } });
        let one = |key: &str, value: &str, group| Answer { key: key.into(), label: key.into(), label_de: None, value: value.into(), shown: value.into(), shown_de: None, recurring: d("1"), once: d("0"), group };
        put_answers(&[one("image", "debian-12", None), one("group_565", "1751", Some(565))], &mut config, &mut payload);
        assert_eq!(payload, json!({ "image": "debian-12", "extra": { "config": { "image": "debian-12" }, "config_options": { "1": 2, "565": 1751 } } }));
        assert_eq!(config["config_options"]["565"], 1751);
        assert_eq!(config["quote_line_items"][0]["group_id"], 565);
    }
}
