use thiserror::Error;

#[derive(Debug, Error, serde::Serialize, serde::Deserialize, Clone, PartialEq, Eq)]
pub enum YipError {
    #[error("I/O error: {0}")]
    Io(String),
    #[error("Cryptographic error: {0}")]
    Crypto(String),
    #[error("Profile error: {0}")]
    Profile(String),
    #[error("Keyring error: {0}")]
    Keyring(String),
    #[error("IPC error: {0}")]
    Ipc(String),
    #[error("CA enrollment error: {0}")]
    Enrollment(String),
}

impl From<std::io::Error> for YipError {
    fn from(err: std::io::Error) -> Self {
        YipError::Io(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_yip_error_io_conversion_and_formatting() {
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "file not found");
        let yip_err: YipError = io_err.into();
        assert_eq!(yip_err, YipError::Io("file not found".to_string()));
        assert_eq!(format!("{yip_err}"), "I/O error: file not found");

        let crypto_err = YipError::Crypto("key error".to_string());
        assert_eq!(format!("{crypto_err}"), "Cryptographic error: key error");

        let profile_err = YipError::Profile("bad profile".to_string());
        assert_eq!(format!("{profile_err}"), "Profile error: bad profile");

        let keyring_err = YipError::Keyring("not found".to_string());
        assert_eq!(format!("{keyring_err}"), "Keyring error: not found");

        let ipc_err = YipError::Ipc("conn refused".to_string());
        assert_eq!(format!("{ipc_err}"), "IPC error: conn refused");

        let enroll_err = YipError::Enrollment("cert error".to_string());
        assert_eq!(format!("{enroll_err}"), "CA enrollment error: cert error");
    }

    #[test]
    fn test_yip_error_serde() {
        let err = YipError::Crypto("bad key".into());
        let json = serde_json::to_string(&err).unwrap();
        let deserialized: YipError = serde_json::from_str(&json).unwrap();
        assert_eq!(err, deserialized);
    }
}
