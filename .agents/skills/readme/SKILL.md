---
name: readme
description: Structure for README files of apps, libraries, packages, and Docker images, with templates. Use when creating, extending, shortening, or reviewing a README or a package page for NuGet or Docker Hub.
---

# README files

Follow the `writing-style` skill for the voice. A small package only needs a description, one example, and a license.

## Order

1. Title (or logo), then badges if they show something useful
2. One or two sentences: what it is, for whom, and what it's built with
3. A screenshot or GIF for apps
4. Features
5. Install or setup, then usage
6. Settings, limitations, and details
7. Build from source
8. License, and special thanks where due

Add a `Navigation` list once the page is long enough to scroll through. Move a long reference to its own file and link it.

## Rules

- Clear up the most likely misunderstanding first
- Each feature is a fragment a user cares about: "Redacted export with preview", not "Export service".
- Introduce an example with its task, show code that runs as pasted, then say what happens or what can go wrong.
- Use obvious placeholders (`MyApp/1.0`, `Path/To/File`), never real credentials.
- Give the default of every setting. Bold the required ones.
- Put a limitation next to the feature it affects.
- Check every command and link against the repository before finishing.

## App

````md
# App

App is a [what it does] for Windows, macOS, and Linux, built with .NET and Avalonia.

![App showing a filtered list](docs/demo.gif)

## Features

- Search with highlighted matches
- Export with preview

## Usage

Open **Settings → General** and pick a folder. To try it without your own files, use **Open sample**.

## Build from source

Install the .NET SDK pinned in [global.json](global.json) and run these commands from the repository root.

```sh
dotnet build App.slnx
dotnet run --project src/App.Desktop
```

## License

App is licensed under [MIT](LICENSE).
````

## Library

````md
# My.Library

[![NuGet](https://img.shields.io/nuget/vpre/My.Library?style=for-the-badge&logo=nuget)](https://www.nuget.org/packages/My.Library/)

Wraps the [Example API](https://example.com/docs). **This API requires authorization.**

## Features

- Get account records
- Upload a file

## Setup

```cs
using My.Library;

var client = new ExampleClient("MyApp/1.0 (contact: me@example.com)");
await client.AuthorizeAsync("login", "password");

// Ready to use
var records = await client.GetRecordsAsync();
```

For DI, consider using the `My.Library.Extensions.Hosting` package.
````

## Settings

````md
- **`APP_LOGIN`** - Account login (required)
- `APP_MAX_USERS` - The most users at once (default: `32`)
- `APP_MODE` - values:
  - `Normal` (default)
  - `Strict`
````
