use serde::Serialize;
use std::io::{self, Write};

/// Count the exact compact JSON encoding without retaining its bytes.
pub(crate) fn serialized_len(value: &(impl Serialize + ?Sized)) -> serde_json::Result<usize> {
    #[derive(Default)]
    struct ByteCounter(usize);

    impl Write for ByteCounter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 = self
                .0
                .checked_add(bytes.len())
                .ok_or_else(|| io::Error::other("serialized JSON size overflow"))?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut counter = ByteCounter::default();
    serde_json::to_writer(&mut counter, value)?;
    Ok(counter.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn byte_count_preserves_json_escaping_and_nested_values() {
        let value = json!({
            "text": "\"\\\n\u{0000}مرحبا🌿",
            "nested": [true, null, 123, -45, [], {"key": "value"}],
        });
        assert_eq!(
            serialized_len(&value).unwrap(),
            serde_json::to_vec(&value).unwrap().len()
        );
    }

    #[test]
    fn byte_count_propagates_serialization_failures() {
        struct Invalid;
        impl Serialize for Invalid {
            fn serialize<S: serde::Serializer>(
                &self,
                _: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("invalid fixture"))
            }
        }
        assert!(
            serialized_len(&Invalid)
                .unwrap_err()
                .to_string()
                .contains("invalid fixture")
        );
    }
}
