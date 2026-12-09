# Nginx UI 3.0.9 plugin toast patch

This directory contains a host-side patch for Nginx UI 3.0.9. It is not part of the plugin package; plugin packaging only includes `plugin.json`, both README files, `LICENSE`, and `dist/`.

## Purpose

When a plugin `deploy.validate` call fails on save, the detailed plugin error is displayed through the App context message holder, and `@uozi-admin/curd` then shows the generic "Failed to save data" message in the static holder, painting over the detail.

The patch changes `useMessageDedupe.error` in `app/src/lib/http/error.ts` to use the static `message` instance from `antdv-next` instead of `useGlobalApp().message`. Both messages then share one message holder and stack instead of replacing each other.

The patch is a host-side fix. Installing or updating the plugin does not apply it.

## Apply

Run the commands from the root of a clean Nginx UI v3.0.9 source tree:

```bash
git apply --check /path/to/patches/nginx-ui-3.0.9-plugin-toast.patch
git apply /path/to/patches/nginx-ui-3.0.9-plugin-toast.patch
```

The patch touches one file:

```text
app/src/lib/http/error.ts
```

It is generated against the upstream `v3.0.9` tag. A different Nginx UI version may need the change rebased.

## Build

Build the frontend in the `app` directory, then build the backend from the project root:

```bash
cd app
bun install
bun run build
cd ..
go generate
go build -tags=jsoniter -ldflags "$LD_FLAGS -X 'github.com/0xJacky/Nginx-UI/settings.buildTime=$(date +%s)'" -o nginx-ui -v main.go
```

The upstream manual build documentation lists Go, Bun, and Node.js prerequisites.
