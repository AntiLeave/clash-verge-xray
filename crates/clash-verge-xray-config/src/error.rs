use thiserror::Error;

#[derive(Debug, Error)]
pub enum TranslationError {
    #[error("config must be a YAML mapping")]
    ConfigNotMapping,
    #[error("invalid value for {field}: {value}")]
    InvalidValue { field: &'static str, value: String },
    #[error("proxy {name:?} is missing a server address")]
    MissingServer { name: String },
    #[error("proxy {name:?} has an invalid port")]
    InvalidPort { name: String },
}

pub type Result<T> = std::result::Result<T, TranslationError>;
