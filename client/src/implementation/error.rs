use super::super::ClientError;
use std::fmt;
impl From<&'static str> for ClientError {
    fn from(value: &'static str) -> Self {
        Self::Code(value)
    }
}
impl From<String> for ClientError {
    fn from(value: String) -> Self {
        Self::Detail(value)
    }
}
impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthenticationRevoked => f.write_str("authentication_revoked"),
            Self::HttpStatus(code) => write!(f, "server_http_{code}"),
            Self::Code(code) => f.write_str(code),
            Self::Detail(message) => f.write_str(message),
        }
    }
}
impl std::error::Error for ClientError {}
