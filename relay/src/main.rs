use axum::{routing::get, Json, Router};
use serde::Serialize;
use std::net::SocketAddr;

#[derive(Serialize)]
struct Health {
    status: &'static str,
    service: &'static str,
    version: &'static str,
}

async fn health() -> Json<Health> {
    Json(Health {
        status: "ok",
        service: "acp-relay",
        version: env!("CARGO_PKG_VERSION"),
    })
}

#[tokio::main]
async fn main() {
    let app = Router::new().route("/health", get(health));
    let addr = SocketAddr::from(([127, 0, 0, 1], 8080));

    println!("ACP relay listening on http://{addr}");
    println!("Scaffold only: BOARD, MAIL, identity and MLP endpoints are not implemented yet.");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind relay listener");

    axum::serve(listener, app)
        .await
        .expect("relay server failed");
}
