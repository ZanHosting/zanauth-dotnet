// dotnet run --project examples -- web | protect-api | machine | manage | public | account
var which = args.Length > 0 ? args[0] : "";
switch (which)
{
    case "web": await WebSignIn.RunAsync(); break;
    case "protect-api": await ProtectApi.RunAsync(); break;
    case "machine": await MachineToken.RunAsync(); break;
    case "manage": await ManageApi.RunAsync(); break;
    case "public": await PublicPkce.RunAsync(); break;
    case "account": await Account.RunAsync(); break;
    default: Console.WriteLine("Which example: web, protect-api, machine, manage, public or account"); return 1;
}
return 0;

static class Setting
{
    public static string Get(string name) =>
        Environment.GetEnvironmentVariable(name) ?? throw new InvalidOperationException($"Set {name}.");

    /// <summary>32 random bytes in base64, stored alongside the app's other secrets: openssl rand -base64 32</summary>
    public static byte[][] SessionKeys() => [Convert.FromBase64String(Get("ZANAUTH_SESSION_KEY"))];
}
