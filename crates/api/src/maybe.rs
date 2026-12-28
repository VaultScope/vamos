//! A JSON body that may be left out.

use axum::body::Bytes;
use axum::extract::{FromRequest, Request};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::de::DeserializeOwned;

/// `None` without a body. `Option<Json<T>>` refuses that if the request still says it is JSON, which both frontends do.
pub struct Maybe<T>(pub Option<T>);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for Maybe<T> {
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let body = Bytes::from_request(req, state).await.map_err(IntoResponse::into_response)?;
        if body.iter().all(u8::is_ascii_whitespace) {
            return Ok(Self(None));
        }
        Json::<T>::from_bytes(&body).map(|Json(read)| Self(Some(read))).map_err(IntoResponse::into_response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;

    async fn read(body: &'static str) -> Result<Option<Vec<u8>>, u16> {
        let req = Request::builder().header("content-type", "application/json").body(Body::from(body)).unwrap();
        Maybe::<Vec<u8>>::from_request(req, &()).await.map(|m| m.0).map_err(|r| r.status().as_u16())
    }

    #[tokio::test]
    async fn a_missing_body_is_none_and_a_broken_one_an_error() {
        assert_eq!(read("").await, Ok(None));
        assert_eq!(read("[1]").await, Ok(Some(vec![1])));
        assert_eq!(read("[1").await, Err(400));
    }
}
