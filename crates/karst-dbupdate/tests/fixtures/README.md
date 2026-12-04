# karst-dbupdate test fixtures

- `test-only-rsa-2048.pem`: an RSA-2048 private key (PKCS#8, PEM), generated with
  `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -outform DER` (then `openssl pkey` to PEM) on 2026-11-17
  for these tests only. It signs the synthetic Amazon Linux 2023 `repomd.xml` files the
  integration tests serve (`tests/dbupdate/pgp_sign.rs`), so the signature path is tested
  without Amazon's private key. It is trusted nowhere but in tests, through
  `update_db_with_keys`; production updates use Amazon's pinned key.
