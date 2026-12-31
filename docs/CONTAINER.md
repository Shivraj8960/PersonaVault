# Container deployment

The prerelease image is published to GitHub Container Registry after the container workflow builds, smoke-tests and scans it.

```bash
docker pull ghcr.io/shivraj8960/personavault:0.1.0-rc.1
```

The image runs as UID/GID 10001 and embeds the dashboard. Production mode requires secure cookies and a trusted HTTPS reverse proxy. Publish the application port only on loopback, and forward the canonical Host header from the proxy. Keep the database on a private persistent volume.

```bash
docker volume create personavault-data
docker run -d --name personavault --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8001:8001 \
  -v personavault-data:/var/lib/personavault \
  ghcr.io/shivraj8960/personavault:0.1.0-rc.1
curl -fsS http://127.0.0.1:8001/api/health
```

For a local HTTP-only demo, explicitly set `PERSONAVAULT_ENVIRONMENT=development` and `PERSONAVAULT_COOKIE_SECURE=false` and keep the port bound to loopback. Production use requires the HTTPS, backup and rollback procedures in [the VPS plan](PUBLIC_VPS_DEPLOYMENT.md). Back up the database before upgrades. Bind mounts must be owned by UID/GID 10001 and have mode 0700. Do not run two instances against the same database. Administrative backup and restore require a separate operational plan.

Pin the image digest for deployment after verifying the published version. The container workflow currently builds Linux amd64. No VPS is provisioned by this workflow.

## Publishing a later image

Pull requests build, smoke-test and scan the image without publishing. To publish a new version, first create the reviewed release tag on the exact main commit. Run **Verify and publish container** manually on main and supply that tag, such as `v0.2.0-rc.1`. The workflow checks the tag against the checked-out commit and refuses to overwrite an existing image version. Review the source release and container scan before dispatching. Existing rc.1 images remain unchanged.
