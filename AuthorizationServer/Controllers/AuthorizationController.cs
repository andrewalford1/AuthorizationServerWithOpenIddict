using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Mvc;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using System.Security.Claims;
using System.Threading.Tasks;

namespace AuthorizationServer.Controllers;

public class AuthorizationController : Controller
{
    [HttpGet("~/connect/authorize")]
    [HttpPost("~/connect/authorize")]
    [IgnoreAntiforgeryToken]
    public async Task<IActionResult> Authorize()
    {
        var request = HttpContext.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException(
                "The OpenID Connect request cannot be retrieved");

        // Retrieve the user principal stored in the authentication cookie.
        var result = await HttpContext
            .AuthenticateAsync(
            CookieAuthenticationDefaults.AuthenticationScheme);

        // If the user principle cannot be extracted, redirect the user to
        // the login page.
        if (!result.Succeeded)
        {
            return Challenge(
                authenticationSchemes: CookieAuthenticationDefaults.AuthenticationScheme,
                properties: new AuthenticationProperties
                {
                    RedirectUri = Request.PathBase + Request.Path +
                    QueryString.Create(
                        Request.HasFormContentType ? 
                        [.. Request.Form] :
                        [.. Request.Query])
                });
        }

        // Create a new claims principle.
        var claims = new List<Claim>
        {
            // 'subject' claim which is required.
            new Claim(
                OpenIddictConstants.Claims.Subject,
                result.Principal.Identity.Name),
            new Claim(
                "some claim", "some value")
            .SetDestinations(OpenIddictConstants.Destinations.AccessToken)
        };

        var claimsIdentity = new ClaimsIdentity(
            claims, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);

        var claimsPrinciple = new ClaimsPrincipal(claimsIdentity);

        // Set requested scope (this is not done automatically).
        claimsPrinciple.SetScopes(request.GetScopes());

        // Signing in with the OpenIddict authentication scheme triggers
        // OpenIddict to issue a code (which can be exchanged for an
        // access token).
        return SignIn(
            claimsPrinciple,
            OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    [HttpPost("~/connect/token")]
    public async Task<IActionResult> Exchange()
    {
        var request = HttpContext
            .GetOpenIddictServerRequest() ??
            throw new InvalidOperationException("The OpenID Connect request cannot be retrieved.");

        ClaimsPrincipal claimsPrincipal;

        if (request.IsClientCredentialsGrantType())
        {
            // Note: The client credentials are automatically validated
            // by OpenIddict. If client_id or client_secret are invalid,
            // this action will not be invoked.

            var identity = new ClaimsIdentity(
                OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);

            // Subject us a required field, we use client ID as the subject
            // identifier.
            identity.AddClaim(
                OpenIddictConstants.Claims.Subject,
                request.ClientId ??
                throw new InvalidOperationException("Client ID is missing"));

            // Add a claim. Do not forget to add a destination, otherwise
            // it will not be added to the access token.
            identity.AddClaim(
                "some-claim",
                "some-value",
                OpenIddictConstants.Destinations.AccessToken);

            claimsPrincipal = new ClaimsPrincipal(identity);
            claimsPrincipal.SetScopes(request.GetScopes());
        }
        else if (request.IsAuthorizationCodeGrantType())
        {
            // Retrieve the claims principle stored in the authorization code.
            claimsPrincipal = (
                await HttpContext.AuthenticateAsync(
                OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)
            ).Principal;
        }
        else
        {
            throw new InvalidOperationException(
                "The specified grant type is not supported.");
        }

        // Returning a SignInResult will ask OpenIddict to issue the
        // appropriate access/identity tokens.
        return SignIn(
            claimsPrincipal,
            OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }
}
