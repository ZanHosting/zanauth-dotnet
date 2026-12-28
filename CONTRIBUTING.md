# Contributing

Thank you for your interest in contributing. Bug reports, questions, and pull requests are welcome.

## Build and test

You'll need the .NET 10 SDK. No external packages are downloaded from NuGet because this SDK uses only the .NET standard library.

```sh
dotnet build ZanAuth/ZanAuth.csproj
dotnet run --project tests/Offline     # runs against an in-memory mock issuer
dotnet build examples
```

## Before you open a pull request

- Run all of the commands above; the build treats compiler warnings as errors.
- Keep the public names aligned with ZanAuth's other SDKs (`Client`, `SignIn`, `Session`, `SignOut`, `Tokens`, `Request`, `Machine`, `Account`, and `Api`). A name that diverges in one language is treated as a bug.
- `ZanAuth/Api/ApiGenerated.cs` is generated from ZanAuth's API description. Don't edit it by hand; open an issue describing what needs to change.
- Include a test in `tests/Offline` for any change in behavior.

By contributing, you agree that your contribution will be licensed under the Apache License 2.0, matching the rest of the project.
