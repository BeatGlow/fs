# S3 API reference

Reference material for a pure-Go, read-only S3 client for `github.com/BeatGlow/fs` (`s3://bucket/prefix`).
The wire protocol is HTTP (see the shared RFCs in [`../`](../README.md)), signed with AWS
Signature Version 4, which we implement from the specification with `crypto/hmac` and
`crypto/sha256`. No AWS SDK is used or read.

## License conclusion: URLs and hashes only

The page text is not stored in this repository.

- The live pages on `docs.aws.amazon.com` are covered by the AWS Site Terms and carry no
  open license. We found no statement that permits redistribution.
- The `awsdocs` GitHub repositories used to publish the same text under Creative Commons
  Attribution-ShareAlike 4.0 (sample code under MIT-0). `awsdocs/amazon-s3-userguide` says so in
  its README and `LICENSE`. These repositories are archived, their README says the content is out
  of date, and the S3 API reference repository we tried (`awsdocs/amazon-s3-api-reference`) no
  longer exists. The licensed copy therefore does not match the current pages, and a ShareAlike
  copy would also impose its terms on the files next to it.
- Decision: record the URL, byte size and SHA-256 of each page as fetched on 2026-12-08 in
  [`SOURCES.sha256`](SOURCES.sha256). Agents fetch the pages with `curl` when they need them,
  into a scratch directory outside the repository, and compare the hash to see whether the
  page changed. Short worked examples quoted in tests (the SigV4 example keys and
  signatures) are factual test vectors and carry an attribution comment.

## Pages

| Page | Pri | Used for |
|---|---|---|
| [ListObjectsV2](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectsV2.html) | P1 | Directory emulation: `prefix`, `delimiter`, `max-keys`, `continuation-token`, `start-after`, `encoding-type`, `CommonPrefixes`. |
| [GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html) | P1 | `Range`, `If-Match`, `If-None-Match`, 206 and 416, storage-class errors. |
| [HeadObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html) | P1 | Stat: `Content-Length`, `Last-Modified`, `ETag`, `x-amz-version-id`. |
| [HeadBucket](https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadBucket.html) | P2 | Region discovery through `x-amz-bucket-region`. Added beyond the task list. |
| [ListBuckets](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListBuckets.html) | P3 | Optional `s3://` root listing. |
| [Object](https://docs.aws.amazon.com/AmazonS3/latest/API/API_Object.html), [CommonPrefix](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CommonPrefix.html) | P1 | Element definitions in listings. |
| [Error responses](https://docs.aws.amazon.com/AmazonS3/latest/developerguide/ErrorResponses.html) | P1 | `<Error>` body, codes and HTTP statuses (NoSuchKey, AccessDenied, SlowDown, PermanentRedirect, RequestTimeTooSkewed, InvalidRange, ...). |
| [Common response headers](https://docs.aws.amazon.com/AmazonS3/latest/developerguide/RESTCommonResponseHeaders.html) | P2 | `x-amz-request-id`, `x-amz-id-2`, `x-amz-version-id`. |
| [Authenticating Requests (SigV4)](https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sig-v4-authenticating-requests.html) | P1 | S3-specific overview of header and query authentication. |
| [Using the Authorization header](https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sigv4-auth-using-authorization-header.html) | P1 | `Authorization: AWS4-HMAC-SHA256 Credential=..., SignedHeaders=..., Signature=...`, the 15-minute window, worked GET example. |
| [Using query parameters (presigned URLs)](https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sigv4-query-string-auth.html) | P2 | `X-Amz-Algorithm`, `X-Amz-Credential`, `X-Amz-Date`, `X-Amz-Expires` (up to 7 days), `X-Amz-SignedHeaders`, `X-Amz-Signature`. |
| [Chunked upload signing](https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sigv4-streaming.html) | P3 | Upload only. Listed because it explains `x-amz-content-sha256` values. We never upload. |
| [SigV4 for API requests](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv.html) | P1 | General reference. |
| [Create a signed request](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html) | P1 | Canonical request, string to sign and signing key steps. Says that for S3 you use the literal `UNSIGNED-PAYLOAD` and send the same value in `x-amz-content-sha256`. |
| [Signing elements](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-signing-elements.html) | P2 | Scope, credential, date format. |
| [Troubleshooting SigV4](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-troubleshooting.html) | P2 | Error causes: skew, scope, canonicalization. |
| [Presigned URLs (user guide)](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html) | P2 | Expiry and credential-lifetime rules. |
| [Virtual hosting of buckets](https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html) | P1 | Virtual-hosted style (`bucket.s3.region.amazonaws.com`) versus path style (`s3.region.amazonaws.com/bucket`). |
| [Buckets overview](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingBucket.html) | P3 | Naming rules (dots in names break wildcard TLS in virtual-hosted style). |
| [S3 endpoints](https://docs.aws.amazon.com/general/latest/gr/s3.html) | P2 | Regional endpoint host names. |

Not included: SigV2 (`Authorization: AWS key:sig`, deprecated), SigV4a (multi-region sets,
needs ECDSA P-256, only for multi-region access points), POST policy uploads, every write,
ACL, versioning-management, lifecycle and replication APIs, S3 Express One Zone session auth,
SOAP.

## Third-party compatible stores (public docs only)

Compatibility caveats come from each vendor's public documentation, never from their source.
URLs are recorded without content; read them when starting the compatibility slice.

| Store | Page | Status when checked (2026-12-08) |
|---|---|---|
| MinIO | <https://min.io/docs/minio/linux/reference/s3-api-compatibility.html> | 200 |
| Backblaze B2 | <https://www.backblaze.com/docs/cloud-storage-s3-compatible-api> | 200 |
| Garage | <https://garagehq.deuxfleurs.fr/documentation/reference-manual/s3-compatibility/> | 200 |
| Cloudflare R2 | <https://developers.cloudflare.com/r2/api/s3/api/> | 200 |
| Wasabi | no verified URL; `docs.wasabi.com/v1/docs/s3-api-compatibility` returned 404 | search the vendor docs |

## How this set was assembled

1. Searched the AWS documentation for the pages the task named, then fetched each with `curl`
   on 2026-12-08. The first guesses at S3 API paths for the error and SigV4 pages returned a
   2 KB redirect shell, so those pages came from the `developerguide` path instead.
2. Checked the license on the `awsdocs` GitHub repositories and the AWS site terms, and
   recorded the conclusion above.
3. Deleted the fetched copies and kept `SOURCES.sha256`.
