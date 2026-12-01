//! The request extractors handlers use in place of axum's `Json`, `Path`,
//! `Query` and `Bytes`. Each turns a rejection into an [`ApiError`], so a
//! malformed request gets a JSON body with a stable `code` and a fixed
//! message, never axum's plain-text rejection, whose text quotes serde's
//! error and can quote the input with it.
//!
//! A body that is valid JSON of the wrong shape is 400, as a syntax error
//! is, never axum's 422: on the query routes 422 is a refused query. A body
//! over its route's limit is 413, and one sent without a JSON content type
//! 415.
//!
//! [`Json`] is also the response type, so a module imports one `Json`.

use axum::extract::rejection::{BytesRejection, JsonRejection, PathRejection};
use axum::extract::{FromRequest, FromRequestParts, OptionalFromRequest, Request};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::ApiError;

/// The message of a body over its route's limit.
pub(crate) const BODY_TOO_LARGE: &str = "request body exceeds the size limit";
/// The message of a body that could not be read.
pub(crate) const BODY_UNREADABLE: &str = "could not read the request body";

/// A JSON request body, or a JSON response.
#[derive(Debug, Clone, Copy, Default)]
pub struct Json<T>(pub T);

impl<T, S> FromRequest<S> for Json<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match <axum::Json<T> as FromRequest<S>>::from_request(req, state).await {
            Ok(axum::Json(value)) => Ok(Self(value)),
            Err(rejection) => Err(json_rejection(&rejection)),
        }
    }
}

/// `Option<Json<T>>`: `None` when the request has no `Content-Type`, as
/// axum's `Json` gives it.
impl<T, S> OptionalFromRequest<S> for Json<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Option<Self>, Self::Rejection> {
        match <axum::Json<T> as OptionalFromRequest<S>>::from_request(req, state).await {
            Ok(body) => Ok(body.map(|axum::Json(value)| Self(value))),
            Err(rejection) => Err(json_rejection(&rejection)),
        }
    }
}

impl<T: Serialize> IntoResponse for Json<T> {
    fn into_response(self) -> Response {
        axum::Json(self.0).into_response()
    }
}

fn json_rejection(rejection: &JsonRejection) -> ApiError {
    match rejection {
        JsonRejection::MissingJsonContentType(_) => ApiError::UnsupportedMediaType,
        JsonRejection::JsonSyntaxError(_) => ApiError::BadRequest("request body is not valid JSON"),
        JsonRejection::JsonDataError(_) => {
            ApiError::BadRequest("request body does not have the expected fields")
        }
        JsonRejection::BytesRejection(rejection) => body_rejection(rejection),
        _ => ApiError::BadRequest("malformed request"),
    }
}

/// Typed path parameters. A segment that does not parse (a chunk index that
/// is not a number) is 400.
#[derive(Debug, Clone, Copy, Default)]
pub struct Path<T>(pub T);

impl<T, S> FromRequestParts<S> for Path<T>
where
    T: DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match axum::extract::Path::<T>::from_request_parts(parts, state).await {
            Ok(axum::extract::Path(value)) => Ok(Self(value)),
            // A route whose pattern names no such parameter: the server's
            // fault.
            Err(PathRejection::MissingPathParams(_)) => Err(ApiError::Internal),
            Err(_) => Err(ApiError::BadRequest("invalid path parameter")),
        }
    }
}

/// A typed query string.
#[derive(Debug, Clone, Copy, Default)]
pub struct Query<T>(pub T);

impl<T, S> FromRequestParts<S> for Query<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match axum::extract::Query::<T>::from_request_parts(parts, state).await {
            Ok(axum::extract::Query(value)) => Ok(Self(value)),
            Err(_) => Err(ApiError::BadRequest("invalid query string")),
        }
    }
}

/// The raw request body, within its route's limit.
#[derive(Debug, Clone, Default)]
pub struct Body(pub Bytes);

impl<S> FromRequest<S> for Body
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match <Bytes as FromRequest<S>>::from_request(req, state).await {
            Ok(bytes) => Ok(Self(bytes)),
            Err(rejection) => Err(body_rejection(&rejection)),
        }
    }
}

/// A body that could not be read: over its route's limit (413), or broken
/// off (400).
pub(crate) fn body_rejection(rejection: &BytesRejection) -> ApiError {
    if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
        ApiError::PayloadTooLarge(BODY_TOO_LARGE)
    } else {
        ApiError::BadRequest(BODY_UNREADABLE)
    }
}
