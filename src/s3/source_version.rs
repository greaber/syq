//! Whether a request names the version of the object that it reads.
//!
//! Where a bucket keeps versions, an answer tells which one it is about. The
//! requests that follow name that one, so that they get it even if the object
//! is overwritten meanwhile. But that needs a permission of its own
//! (`s3:GetObjectVersion`), which public buckets and many policies do not
//! grant. Without it, requests ask for the object as it is now, as they do in
//! a bucket without versions.
//!
//! Only requests whose answer is compared with the version and the ETag that
//! were planned may do so. Copies within a service always name the version:
//! the service has written the destination by the time it answers.
use super::client;
use aws_sdk_s3::error::{ProvideErrorMetadata, SdkError};
use aws_smithy_runtime_api::client::orchestrator::HttpResponse;
use std::{
    future::Future,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
};

pub(super) struct SourceVersion {
    /// Requests without the version will not do.
    required: bool,
    /// The service refuses requests that name a version, and answers the same
    /// ones without it.
    refused: AtomicBool,
}

impl SourceVersion {
    /// The version is `required` if the user named it. Another machine that
    /// signs the requests of a copy also signs for that version alone.
    pub fn new(options: &super::Options, signed_elsewhere: bool) -> Self {
        Self {
            required: options.source_version.is_some() || signed_elsewhere,
            refused: AtomicBool::new(false),
        }
    }

    /// Make the request that `send` makes for the version it is given, which
    /// is `version` or none. The answer can be about another version then.
    /// Before the caller uses any of it, it has to compare the answer's version
    /// and ETag with those it expects.
    pub async fn request<T, E, F>(
        &self,
        version: Option<&str>,
        send: impl Fn(Option<String>) -> F,
    ) -> Result<T, SdkError<E, HttpResponse>>
    where
        E: ProvideErrorMetadata,
        F: Future<Output = Result<T, SdkError<E, HttpResponse>>>,
    {
        let named = version.filter(|_| !self.refused.load(Relaxed));
        // Drop the first result before awaiting the retry. Otherwise every
        // request reserves room for a second copy of the SDK response.
        match send(named.map(str::to_owned)).await {
            Err(error)
                if named.is_some()
                    && !self.required
                    && forbidden(&error)
                    && !client::archived(&error) => {}
            answer => return answer,
        }
        // Seldom needed, so it takes no room in every request's future.
        let answer = Box::pin(send(None)).await;
        // A refusal for another reason says nothing about versions.
        if answer.is_ok() {
            self.refused.store(true, Relaxed);
        }
        answer
    }
}

fn forbidden<E>(error: &SdkError<E, HttpResponse>) -> bool {
    let response = error.raw_response();
    response.is_some_and(|response| response.status().as_u16() == 403)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_sdk_s3::{error::ErrorMetadata, operation::get_object::GetObjectError};
    use std::sync::Mutex;

    /// What the service gives, or the status and the code of its refusal.
    type Answer = Result<&'static str, (u16, &'static str)>;

    const REFUSED: Answer = Err((403, "AccessDenied"));

    /// Ask for version `v1`. The service gives `named` if a request names it, and
    /// else `unnamed`. Returns the object or the code of the refusal, and the
    /// version that each request named.
    async fn ask(
        source_version: &SourceVersion,
        named: Answer,
        unnamed: Answer,
    ) -> (Result<&'static str, String>, Vec<Option<String>>) {
        let asked = Mutex::new(Vec::new());
        let send = |version: Option<String>| {
            let answer = if version.is_some() { named } else { unnamed };
            asked.lock().unwrap().push(version);
            async move {
                answer.map_err(|(status, code)| {
                    let response = HttpResponse::new(status.try_into().unwrap(), "".into());
                    let error = ErrorMetadata::builder().code(code).build();
                    SdkError::service_error(GetObjectError::generic(error), response)
                })
            }
        };
        let answer = source_version.request(Some("v1"), send).await;
        let answer = answer.map_err(|error| error.code().unwrap().to_owned());
        (answer, asked.into_inner().unwrap())
    }

    fn v1() -> Option<String> {
        Some("v1".into())
    }

    fn source_version(options: &[&str], signed_elsewhere: bool) -> SourceVersion {
        let command = ["cp", "--from", "s3://bucket", "key", "--as", "file"];
        let command = command.iter().chain(options).map(Into::into);
        let args = crate::cli::Args::parse_args(&command.collect::<Vec<_>>()).unwrap();
        SourceVersion::new(&args.storage.options.unwrap(), signed_elsewhere)
    }

    #[tokio::test]
    async fn a_refused_version_is_not_named_again() {
        let version = source_version(&[], false);
        for asked in [vec![v1(), None], vec![None]] {
            let answer = ask(&version, REFUSED, Ok("current")).await;
            assert_eq!(answer, (Ok("current"), asked));
        }
    }

    #[tokio::test]
    async fn only_a_refusal_of_the_version_itself_counts() {
        let version = source_version(&[], false);
        // The object is refused altogether, for the reason given last.
        let answer = ask(&version, REFUSED, Err((403, "Other"))).await;
        assert_eq!(answer, (Err("Other".into()), vec![v1(), None]));
        // These would be no different without the version, or bring another one.
        for (status, code) in [
            (403, "InvalidObjectState"),
            (404, "NoSuchVersion"),
            (503, "SlowDown"),
        ] {
            let answer = ask(&version, Err((status, code)), Ok("current")).await;
            assert_eq!(answer, (Err(code.into()), vec![v1()]));
        }
        let answer = ask(&version, Ok("planned"), Ok("current")).await;
        assert_eq!(answer, (Ok("planned"), vec![v1()]));
    }

    #[tokio::test]
    async fn a_version_that_was_chosen_or_signed_for_stays() {
        for version in [
            source_version(&["--s3-version-id", "v1"], false),
            source_version(&[], true),
        ] {
            for _ in 0..2 {
                let answer = ask(&version, REFUSED, Ok("current")).await;
                assert_eq!(answer, (Err("AccessDenied".into()), vec![v1()]));
            }
        }
    }
}
