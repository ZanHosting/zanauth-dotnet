// Example: list an organization's apps and fetch the first one using the customer-area API.
//   ZANAUTH_KEY is a static API key from your ZanAuth account, not an application secret.
//   ZANAUTH_GALAXY_ID and ZANAUTH_SOLAR_SYSTEM_ID identify the organization; ZANAUTH_API_URL defaults to https://zanauth.com.
using System.Text.Json;
using ZanAuth;

static class ManageApi
{
    public static async Task RunAsync()
    {
        var key = Setting.Get("ZANAUTH_KEY");
        var client = new Client("https://auth.zanauth.com", "manage", new ClientOptions
        {
            ApiUrl = Environment.GetEnvironmentVariable("ZANAUTH_API_URL") ?? "https://zanauth.com",
            ApiToken = _ => Task.FromResult(key),
        });
        var galaxyId = Setting.Get("ZANAUTH_GALAXY_ID");
        var solarSystemId = Setting.Get("ZANAUTH_SOLAR_SYSTEM_ID");
        var planets = client.Api.Galaxies.SolarSystems.Planets;

        await foreach (var app in planets.ListAsync(galaxyId, solarSystemId))
        {
            var id = app.GetProperty("planet_id").GetString()!;
            Console.WriteLine($"{id} {app.GetProperty("display_name")}");
            Console.WriteLine(JsonSerializer.Serialize(await planets.GetAsync(galaxyId, solarSystemId, id)));
            break;
        }
    }
}
