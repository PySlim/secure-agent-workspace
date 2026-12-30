# Playwright screenshots in a workspace (remote browser as a service)

Projects whose visual tests (`toHaveScreenshot`) were recorded in the official Playwright container
(`mcr.microsoft.com/playwright`) cannot reuse those screenshots with the workspace's own Chromium: browser build and
fonts differ, so every comparison fails by a few hundred pixels without any real change. Regenerating them in the
workspace would break the CI that uses the container. There is no Docker in a workspace, but Playwright can run the
**browser** elsewhere: in that same image, as a [service](../../workspace/README.en.md) of the project.

```
workspace (tests, dev server on 127.0.0.1)  ──ws://pw:3000──►  service «pw» (official image, browsers)
                                            ◄── <loopback> tunnel: the browser reaches 127.0.0.1 of the workspace
```

## Steps

1. **Image** (once per Playwright version). Copy [`Containerfile`](Containerfile) into the repository (for example
   `e2e/pw-server.Containerfile`), set both versions to the project's `@playwright/test` (see `package-lock.json`),
   commit it, and on the host:
   ```
   ws image build PROJECT REPO_DIR --file e2e/pw-server.Containerfile --tag pw-server:1.64.1
   ```
2. **Service** in `.claude-ws.yaml`, then `ws project add` (it asks before running it):
   ```yaml
   services:
     pw:
       image: localhost/pw-server:1.64.1
       memory: 2g
   ```
3. **Tests** in the workspace, with no change to the project's configuration:
   ```
   PW_TEST_CONNECT_WS_ENDPOINT=ws://pw:3000/ PW_TEST_CONNECT_EXPOSE_NETWORK='<loopback>' npx playwright test
   ```
   `PW_TEST_CONNECT_EXPOSE_NETWORK='<loopback>'` makes the remote browser reach `127.0.0.1`/`localhost` through the
   test runner, so `webServer` entries and `baseURL: http://127.0.0.1:…` keep working. Other hosts the browser needs
   go through the same option (comma-separated) or must be reachable from the service (they are not: services have
   no internet).

## Notes

- The image version, the package version in it and the project's `@playwright/test` must match; when the project
  upgrades Playwright, build a new image and change the service's `image:` (the service is recreated).
- A configuration that picks a local browser (`channel: "chrome"`, `launchOptions.executablePath`) was not tested
  with a remote one, and the official image has no Google Chrome. Drop those options when the remote browser is in
  use:
  ```ts
  use: { ...(process.env.PW_TEST_CONNECT_WS_ENDPOINT ? {} : { channel: "chrome" }) }
  ```
- Update screenshots (`--update-snapshots`) only through the remote browser, never with the workspace's Chromium.

## Tested

With Podman 5 (rootless), the image built with `ws image build`'s options and the service with `services:`' options
(no extra capabilities, internal network): screenshots recorded inside `mcr.microsoft.com/playwright:v1.64.1-noble`
matched when the tests ran in a confined workspace against the service; the same tests with the workspace's
Chromium differed by 1,129 pixels; a 1 px layout change against the service was detected (8,773 pixels).
