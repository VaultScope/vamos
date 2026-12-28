pub mod activity;
pub mod analytics;
pub mod blog;
pub mod coupons;
pub mod customers;
pub mod dashboard;
pub mod departments;
pub mod email_logs;
pub mod email_templates;
pub mod forum;
pub mod internal_tools;
pub mod invoices;
pub mod jobs;
pub mod mailboxes;
pub mod media;
pub mod notices;
pub mod notifications;
pub mod webhooks;
pub mod ocd;
pub mod partners;
pub mod ports;
pub mod pricing_changes;
pub mod discord;
pub mod products;
pub mod providers;
pub mod reliablesite;
pub mod service_access;
pub mod service_forms;
pub mod services;
pub mod settings;
pub mod staff;
pub mod tax_rates;
pub mod ticket_offers;
pub mod tickets;

use utoipa_axum::router::OpenApiRouter;

use crate::state::AppState;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .nest("/activity", activity::routes())
        .nest("/analytics", analytics::routes())
        .nest("/blog", blog::routes())
        .nest("/coupons", coupons::routes())
        .nest("/customers", customers::routes())
        .nest("/dashboard", dashboard::routes())
        .nest("/departments", departments::routes())
        .nest("/email-logs", email_logs::routes())
        .nest("/email-templates", email_templates::routes())
        .nest("/forum", forum::routes())
        .nest("/internal-tools", internal_tools::routes())
        .nest("/invoices", invoices::routes())
        .nest("/jobs", jobs::routes())
        .nest("/media", media::routes())
        .nest("/notices", notices::routes())
        .nest("/notifications", notifications::routes())
        .nest("/webhooks", webhooks::routes())
        .nest("/ocd", ocd::routes())
        .nest("/partners", partners::routes())
        .nest("/ports", ports::routes())
        .nest("/pricing-changes", pricing_changes::routes())
        .nest("/discord", discord::routes())
        .nest("/products", products::routes())
        .nest("/providers", providers::routes())
        .nest("/reliablesite", reliablesite::routes())
        .nest("/services", services::routes().merge(service_access::routes()))
        .nest("/service-forms", service_forms::routes())
        .nest("/settings", settings::routes())
        .nest("/staff", staff::routes())
        .nest("/tax-rates", tax_rates::routes())
        .nest("/tickets", tickets::routes().merge(ticket_offers::routes()))
        .nest("/mailboxes", mailboxes::routes())
}
