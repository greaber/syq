use super::*;
use crate::s3::authorization::{Authorization, Unsigned};
use crate::s3::multipart::{New, Place};
use aws_sdk_s3::operation::head_object::HeadObjectOutput;
use std::collections::HashMap;

pub(crate) enum Prepared {
    Skipped,
    Preview,
    Download(Box<HeadObjectOutput>),
    Upload {
        key: String,
        metadata: Option<HashMap<String, String>>,
        id: Option<String>,
        unmeasured: bool,
        metadata_update: Option<Box<super::super::metadata_copy::Prepared>>,
    },
}

impl Session {
    async fn authorize(&self, mut requests: Vec<Unsigned>) -> Result<()> {
        let Some(authorization) = &self.authorization else {
            return Ok(());
        };
        for request in &mut requests {
            // Use the same canonical fields as the executing HTTP transport.
            // Content headers still travel with metadata updates, but are not
            // part of this authorization lookup key.
            request
                .headers
                .retain(|name, _| crate::s3::authorization::signed_header(name, &request.method));
            request.bucket =
                (self.options.bucket != authorization.bucket).then(|| self.options.bucket.clone());
            let headers = self
                .options
                .headers_for(&request.method, request.query.keys().map(String::as_str));
            for super::super::Header(name, value) in headers {
                if crate::s3::authorization::signed_header(name, &request.method) {
                    request.headers.insert(name.clone(), value.clone());
                }
            }
        }
        let authorization = authorization.clone();
        tokio::task::spawn_blocking(move || authorization.authorize(requests)).await?
    }

    pub(super) async fn prepare(
        &self,
        plan: &Plan<'_>,
        size: Option<u64>,
        pipeline: bool,
    ) -> Result<Option<Prepared>> {
        if self.authorization.is_none() {
            return Ok(None);
        }
        if plan.options.route == crate::s3::Route::Download {
            let head = self
                .client
                .head_object()
                .bucket(&self.options.bucket)
                .key(&plan.key)
                .set_version_id(plan.options.source_version.clone())
                .send();
            let head = (self.window.request(head).await)
                .map_err(|e| e.into_service_error())
                .context("inspect source object")?;
            client::check_version(plan.options.source_version.as_deref(), head.version_id())?;
            head.e_tag().context("S3 HEAD omitted ETag")?;
            let mut get = Unsigned::new("GET", &plan.key);
            // The reader names the same version; see `download`.
            if let Some(version) = plan.options.source_version.as_deref().or(head.version_id()) {
                get = get.query("versionId", version);
            }
            self.authorize(vec![get]).await?;
            return Ok(Some(Prepared::Download(Box::new(head))));
        }
        check_placement(&self.client, plan).await?;
        if plan.controls.report.skipped() {
            return Ok(Some(Prepared::Skipped));
        }
        if plan.controls.report.dry_run {
            return Ok(Some(Prepared::Preview));
        }
        let metadata = upload_metadata(plan);
        let mut put = Unsigned::new("PUT", &plan.key);
        if let Some(metadata) = &metadata {
            for (name, value) in metadata {
                put = put.header(&format!("x-amz-meta-{name}"), value);
            }
        }
        if must_be_new(plan) {
            put = put.header("if-none-match", "*");
        }
        let mut requests = vec![put];
        let mut metadata_update = None;
        if plan.controls.metadata.if_exists == Some(crate::cli::IfExists::ErrorIfDifferent)
            && !is_new(plan)
        {
            requests.push(Unsigned::new("GET", &plan.key));
            if metadata_update_flags(plan) != 0 {
                requests.push(Unsigned::new("HEAD", &plan.key));
                let head = client::head_output(&self.client, &self.options.bucket, &plan.key, None);
                if let Some(head) = self.window.request(head).await? {
                    if let Some(fields) = metadata_update_fields(plan, &head, metadata.as_ref())? {
                        metadata_update = Some((head, fields));
                    }
                }
            }
        }
        let count = size.map_or(10_000, |size| size.div_ceil(self.options.part_size).max(1));
        anyhow::ensure!(
            count <= 10_000,
            "stream exceeds 10,000 multipart parts; choose a larger s3-part-size"
        );
        let unmeasured = size.is_none() && pipeline;
        let mut id = None;
        if !unmeasured && size.is_none_or(|size| size >= self.options.part_size) {
            self.multipart(plan, &metadata, count, &mut id, &mut requests)
                .await?;
        }
        let metadata_update = if let Some((head, fields)) = metadata_update {
            let update = super::super::metadata_copy::Prepared::prepare(
                &self.client,
                &self.options,
                &plan.key,
                &head,
                fields,
                self.options.part_size,
                metadata_copy_limit(plan),
            );
            match self.window.request(update).await {
                Ok(update) => {
                    requests.extend(update.requests());
                    Some(Box::new(update))
                }
                Err(error) => {
                    if let Some(id) = &id {
                        let _ = self.abort(&plan.key, id).await;
                    }
                    return Err(error);
                }
            }
        } else {
            None
        };
        if let Err(error) = self.authorize(requests).await {
            if let Some(update) = &metadata_update {
                update.abort(&self.client, &self.options.bucket).await;
            }
            if let Some(id) = &id {
                let _ = self.abort(&plan.key, id).await;
            }
            return Err(error);
        }
        if unmeasured || is_temporary(&id) {
            let signer = self.authorization.as_ref().unwrap();
            signer.stay_open();
            // A stream of unknown length can still turn out to be small.
            if size.is_some() && !unmeasured {
                signer.ask_to_stay();
            }
        }
        Ok(Some(Prepared::Upload {
            unmeasured,
            key: plan.key.clone(),
            metadata,
            id,
            metadata_update,
        }))
    }

    async fn multipart(
        &self,
        plan: &Plan<'_>,
        metadata: &Option<HashMap<String, String>>,
        count: u64,
        upload_id: &mut Option<String>,
        requests: &mut Vec<Unsigned>,
    ) -> Result<()> {
        let new = New::of(&self.options, &plan.key, must_be_new(plan))?;
        let create = self
            .client
            .create_multipart_upload()
            .bucket(&self.options.bucket)
            .key(&new.key)
            .set_metadata(metadata.clone())
            .send();
        let created = (self.window.request(create).await)
            .map_err(|e| e.into_service_error())
            .context("prepare multipart stream upload")?;
        let id = new.id(created.upload_id().context("S3 omitted upload ID")?);
        *upload_id = Some(id.clone());
        let place = Place::of(&plan.key, &id);
        let (key, id) = (&*place.key, place.id);
        // Authorize cleanup before the potentially large part batch.
        self.authorize(vec![Unsigned::new("DELETE", key).query("uploadId", id)])
            .await?;
        for number in 1..=count {
            requests.push(
                Unsigned::new("PUT", key)
                    .query("uploadId", id)
                    .query("partNumber", &number.to_string()),
            );
        }
        // One with a temporary name needs more signatures after this. If it cannot get
        // any, it had better not be complete either.
        if !place.is_temporary() {
            let complete = Unsigned::new("POST", key).query("uploadId", id);
            requests.push(match must_be_new(plan) {
                true => complete.header("if-none-match", "*"),
                false => complete,
            });
        }
        Ok(())
    }

    /// Keep a ready-to-disconnect authorization for all remaining parts
    /// only once a producer really has filled a whole part.
    pub(super) async fn prepare_remaining_parts(
        &self,
        plan: &Plan<'_>,
        metadata: &Option<HashMap<String, String>>,
        upload_id: &mut Option<String>,
    ) -> Result<()> {
        let mut requests = Vec::new();
        self.multipart(plan, metadata, 10_000, upload_id, &mut requests)
            .await?;
        self.authorize(requests).await
    }

    pub(crate) async fn abort_prepared(&self, prepared: &Prepared) {
        if let Prepared::Upload {
            key,
            id,
            metadata_update,
            unmeasured,
            ..
        } = prepared
        {
            if let Some(id) = id {
                let _ = self.abort(key, id).await;
            }
            if let Some(update) = metadata_update {
                update.abort(&self.client, &self.options.bucket).await;
            }
            if *unmeasured || is_temporary(id) {
                if let Some(signer) = &self.authorization {
                    signer.let_go().await;
                }
            }
        }
    }

    pub(crate) async fn prepare_callback(
        &self,
        key: String,
        upload: bool,
        pipeline: bool,
        controls: &crate::descriptor_copy::controls::Controls,
    ) -> Result<Option<Prepared>> {
        let mut options = self.options.clone();
        options.route = if upload {
            crate::s3::Route::Upload
        } else {
            crate::s3::Route::Download
        };
        let plan = Plan {
            session: self,
            controls,
            options,
            target: key.clone(),
            key,
            placement: Default::default(),
            source_meta: None,
        };
        self.prepare(&plan, controls.expected.size, pipeline).await
    }

    pub(crate) async fn abort(&self, key: &str, id: &str) -> Result<()> {
        let abort = crate::s3::cancel::abort_upload(&self.client, &self.options.bucket, key, id);
        (self.window.request(abort).await).map_err(|e| e.into_service_error())?;
        Ok(())
    }
}

/// Whether an upload has a temporary name until it is complete.
pub(super) fn is_temporary(upload: &Option<String>) -> bool {
    let upload = upload.as_deref();
    upload.is_some_and(|id| Place::of("", id).is_temporary())
}

pub(super) async fn connect(
    args: &crate::cli::Args,
    options: &Options,
    target: &str,
    existence: crate::cli::Existence,
) -> Result<Option<Arc<Authorization>>> {
    let crate::cli::AuthFrom::Provider(crate::auth_from::Provider::Return(name)) = &args.auth_from
    else {
        return Ok(None);
    };
    crate::s3::authorization::connect_request(name, request(args, options, target, existence))
        .await
        .map(Some)
}

pub(crate) fn request(
    args: &crate::cli::Args,
    options: &Options,
    target: &str,
    existence: crate::cli::Existence,
) -> crate::s3::authorization::Request {
    use crate::s3::authorization::{Request, Scope, DEFAULT_LIFETIME};
    let upload = options.route == crate::s3::Route::Upload;
    Request {
        bucket: options.bucket.clone(),
        endpoint: options.endpoint.clone(),
        region: options.region.clone(),
        profile: options.profile.clone(),
        scopes: vec![Scope {
            key: if options.source_version.is_some() {
                target
            } else {
                target.trim_end_matches('/')
            }
            .into(),
            descendants: options.source_version.is_none(),
        }],
        source: None,
        source_version: options.source_version.clone(),
        removal: None,
        acl: crate::s3::authorization::acl_headers(options),
        upload: upload && !args.dry_run,
        delete: false,
        create_only: args.ignore_existing || existence == crate::cli::Existence::New,
        conditional: args.ignore_existing
            || existence == crate::cli::Existence::New
            || args.protects_existing_contents(),
        lifetime: DEFAULT_LIFETIME,
        headers: crate::s3::authorization::command_headers(options),
        max_delete: None,
    }
}
