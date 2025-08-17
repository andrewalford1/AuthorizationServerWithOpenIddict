using AuthorizationServer;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
{
    builder.Services.AddControllersWithViews();

    builder.Services
        .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
        .AddCookie(CookieAuthenticationDefaults.AuthenticationScheme, options =>
        {
            options.LoginPath = "/account/login";
        });

    builder.Services.AddDbContext<DbContext>(options =>
    {
        options.UseInMemoryDatabase(nameof(DbContext));

        // Register the entity sets needed by OpenIddict.
        options.UseOpenIddict();
    });

    builder.Services
        .AddOpenIddict()
        .AddCore(options =>
        {
            options
            .UseEntityFrameworkCore()
            .UseDbContext<DbContext>();
        })
        .AddServer(options =>
        {
            options.AllowClientCredentialsFlow();
            options
            .AllowAuthorizationCodeFlow()
            .RequireProofKeyForCodeExchange();

            options
            .SetTokenEndpointUris("/connect/token")
            .SetAuthorizationEndpointUris("/connect/authorize");

            // For OpenIddict to be able to encrypt and sign tokens
            // we need to register two keys, one for encrypting and
            // one for signing.In this example we'll use ephemeral keys.
            // Ephemeral keys are automatically discarded when the
            // application shuts down and payloads signed or encrypted
            // using these key are therefore automatically invalidated.
            // This method should only be used during development.
            // On production, using a X.509 certificate is recommended.
            options
            .AddEphemeralEncryptionKey()
            .AddEphemeralSigningKey()
            .DisableAccessTokenEncryption();

            // Register scopes (permissions).
            options.RegisterScopes("api");

            options
            .UseAspNetCore()
            .EnableTokenEndpointPassthrough()
            .EnableAuthorizationEndpointPassthrough();
        });

    builder.Services.AddHostedService<TestData>();
}

var app = builder.Build();
{
    if (builder.Environment.IsDevelopment())
    {
        app.UseDeveloperExceptionPage();
    }

    app.UseStaticFiles();
    app.UseRouting();

    app.UseAuthentication();

    app.MapDefaultControllerRoute();
    app.Run();
}
