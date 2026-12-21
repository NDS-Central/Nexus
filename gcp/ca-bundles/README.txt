Certificate-authority bundles for the container image
======================================================

Files placed in this folder are copied into the image as /app/ca/<name> (see gcp/Dockerfile). Use it for
the CA certificate the application must trust to VERIFY a server it connects to, for example:

  Amazon RDS      download https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem
                  save it here as rds-global-bundle.pem, and end DATABASE_URL with
                  ?sslmode=verify-full&sslrootcert=/app/ca/rds-global-bundle.pem

  An internal CA  (remote agents, SMTP relay): save its PEM here and point AGENT_CA_BUNDLE / SMTP_CA_BUNDLE
                  at /app/ca/<name>.

Only PUBLIC certificates belong here. Never put a private key in this folder.
