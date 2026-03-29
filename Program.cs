using System.Globalization;
using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.AspNetCore.HttpLogging;
using Microsoft.AspNetCore.Localization;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.ResponseCompression;
using MiddlewareGraph.Extensions;

var builder = WebApplication.CreateBuilder(args);

// ───────────────────────────────────────
// SERVICES — Production-like registration
// ───────────────────────────────────────

builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

// Authentication (Cookie-based for demo)
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/auth/login";
        options.AccessDeniedPath = "/auth/denied";
        options.ExpireTimeSpan = TimeSpan.FromHours(1);
    });

// Authorization with policies
builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("AdminOnly", policy => policy.RequireRole("Admin"));
    options.AddPolicy("Authenticated", policy => policy.RequireAuthenticatedUser());
});

// CORS
builder.Services.AddCors(options =>
{
    options.AddPolicy("AllowFrontend", policy =>
        policy.WithOrigins("http://localhost:3000", "https://myapp.com")
              .AllowAnyMethod()
              .AllowAnyHeader()
              .AllowCredentials());

    options.AddDefaultPolicy(policy =>
        policy.AllowAnyOrigin()
              .AllowAnyMethod()
              .AllowAnyHeader());
});

// Response Compression (gzip + brotli)
builder.Services.AddResponseCompression(options =>
{
    options.EnableForHttps = true;
    options.Providers.Add<BrotliCompressionProvider>();
    options.Providers.Add<GzipCompressionProvider>();
});

// Response Caching
builder.Services.AddResponseCaching();

// Rate Limiting
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;

    options.AddFixedWindowLimiter("fixed", limiter =>
    {
        limiter.PermitLimit = 100;
        limiter.Window = TimeSpan.FromMinutes(1);
        limiter.QueueLimit = 5;
    });

    options.AddSlidingWindowLimiter("sliding", limiter =>
    {
        limiter.PermitLimit = 60;
        limiter.Window = TimeSpan.FromMinutes(1);
        limiter.SegmentsPerWindow = 6;
    });
});

// Health Checks
builder.Services.AddHealthChecks()
    .AddCheck("database", () =>
        Microsoft.Extensions.Diagnostics.HealthChecks.HealthCheckResult.Healthy("DB connection OK"))
    .AddCheck("redis", () =>
        Microsoft.Extensions.Diagnostics.HealthChecks.HealthCheckResult.Healthy("Redis connection OK"))
    .AddCheck("external-api", () =>
        Microsoft.Extensions.Diagnostics.HealthChecks.HealthCheckResult.Healthy("External API reachable"));

// HTTP Logging
builder.Services.AddHttpLogging(options =>
{
    options.LoggingFields = HttpLoggingFields.RequestPath | HttpLoggingFields.RequestMethod | HttpLoggingFields.ResponseStatusCode;
});

// Session
builder.Services.AddDistributedMemoryCache();
builder.Services.AddSession(options =>
{
    options.IdleTimeout = TimeSpan.FromMinutes(30);
    options.Cookie.HttpOnly = true;
    options.Cookie.IsEssential = true;
    options.Cookie.Name = ".MiddlewareGraphDemo.Session";
});

// ───────────────────────────────────────
// MIDDLEWAREGRAPH — with ordering rules
// ───────────────────────────────────────
builder.Services.AddMiddlewareGraph(options =>
{
    options.Dashboard.Enabled = true;
    options.Dashboard.Path = "/middlewaregraph";
    options.Metrics.Enabled = true;
    options.Metrics.RingBufferSize = 256;
    options.Validation.ThrowOnViolation = false;
    options.Diagnostics.EnableRequestTracing = false;
});

var app = builder.Build();

// ───────────────────────────────────────
// MIDDLEWARE PIPELINE — Production order
// ───────────────────────────────────────

// 1. MiddlewareGraph — must be first to capture everything
app.UseMiddlewareGraph();

// 2. Exception Handler — catches all unhandled exceptions
app.UseExceptionHandler(error =>
{
    error.Run(async context =>
    {
        context.Response.StatusCode = 500;
        context.Response.ContentType = "application/json";
        var exception = context.Features.Get<IExceptionHandlerFeature>();
        await context.Response.WriteAsJsonAsync(new
        {
            error = "Internal Server Error",
            message = app.Environment.IsDevelopment() ? exception?.Error.Message : "An error occurred",
            traceId = context.TraceIdentifier
        });
    });
});

// 3. HSTS (HTTP Strict Transport Security)
if (!app.Environment.IsDevelopment())
{
    app.UseHsts();
}

// 4. HTTPS Redirection
// app.UseHttpsRedirection(); // disabled for localhost demo

// 5. Response Compression
app.UseResponseCompression();

// 6. Request Localization
app.UseRequestLocalization(new RequestLocalizationOptions
{
    DefaultRequestCulture = new RequestCulture("en-US"),
    SupportedCultures = new[] { new CultureInfo("en-US"), new CultureInfo("es"), new CultureInfo("fr") },
    SupportedUICultures = new[] { new CultureInfo("en-US"), new CultureInfo("es"), new CultureInfo("fr") }
});

// 7. Custom Security Headers Middleware
app.Use(async (context, next) =>
{
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    context.Response.Headers["X-Frame-Options"] = "DENY";
    context.Response.Headers["X-XSS-Protection"] = "1; mode=block";
    context.Response.Headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
    context.Response.Headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
    await next();
});

// 8. HTTP Logging
app.UseHttpLogging();

// 9. Response Caching
app.UseResponseCaching();

// 10. Static Files
app.UseStaticFiles();

// 11. CORS — must come before routing
app.UseCors("AllowFrontend");

// 12. Rate Limiting
app.UseRateLimiter();

// 13. Custom Request Timing Middleware
app.Use(async (context, next) =>
{
    var stopwatch = System.Diagnostics.Stopwatch.StartNew();
    context.Response.OnStarting(() =>
    {
        stopwatch.Stop();
        context.Response.Headers["X-Response-Time"] = $"{stopwatch.ElapsedMilliseconds}ms";
        return Task.CompletedTask;
    });
    await next();
});

// 14. Routing
app.UseRouting();

// 15. Session
app.UseSession();

// 16. Authentication — must come before Authorization
app.UseAuthentication();

// 17. Authorization — must come after Authentication
app.UseAuthorization();

// 18. Swagger (dev only)
if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

// ───────────────────────────────────────
// ENDPOINTS
// ───────────────────────────────────────

app.MapControllers();

// Home
app.MapGet("/", () => Results.Ok(new
{
    app = "MiddlewareGraph Production Demo",
    dashboard = "/middlewaregraph",
    endpoints = new[]
    {
        "GET  /                        - This page",
        "GET  /api/products            - Product list",
        "GET  /api/products/{id}       - Product by ID",
        "POST /api/orders              - Create order (auth required)",
        "GET  /api/admin/stats         - Admin stats (admin role required)",
        "GET  /api/slow                - Slow endpoint (500ms)",
        "GET  /api/error               - Throws exception",
        "GET  /auth/login?user=admin   - Simulate login",
        "GET  /auth/logout             - Logout",
        "GET  /health                  - Health check",
        "GET  /middlewaregraph          - Pipeline dashboard",
        "GET  /middlewaregraph/metrics  - Latency metrics",
        "GET  /middlewaregraph/json     - Pipeline JSON",
        "GET  /middlewaregraph/mermaid  - Mermaid diagram"
    }
}));

// Products API (public)
app.MapGet("/api/products", () =>
{
    var products = Enumerable.Range(1, 10).Select(i => new
    {
        id = i,
        name = $"Product {i}",
        price = Math.Round(9.99 + i * 5.50, 2),
        category = i % 3 == 0 ? "Electronics" : i % 2 == 0 ? "Clothing" : "Books",
        inStock = i % 4 != 0
    });
    return Results.Ok(products);
}).RequireRateLimiting("fixed");

app.MapGet("/api/products/{id:int}", (int id) =>
{
    if (id < 1 || id > 100)
        return Results.NotFound(new { error = "Product not found" });

    return Results.Ok(new
    {
        id,
        name = $"Product {id}",
        price = Math.Round(9.99 + id * 5.50, 2),
        description = $"Detailed description of product {id}",
        createdAt = DateTime.UtcNow.AddDays(-id)
    });
});

// Orders API (requires authentication)
app.MapPost("/api/orders", [Authorize(Policy = "Authenticated")] (HttpContext ctx) =>
{
    var user = ctx.User.Identity?.Name ?? "unknown";
    return Results.Created("/api/orders/1", new
    {
        orderId = Guid.NewGuid().ToString("N")[..8],
        user,
        status = "created",
        timestamp = DateTime.UtcNow
    });
}).RequireRateLimiting("sliding");

// Admin endpoint (requires Admin role)
app.MapGet("/api/admin/stats", [Authorize(Policy = "AdminOnly")] () =>
{
    return Results.Ok(new
    {
        totalUsers = 1247,
        activeOrders = 89,
        revenue = 45230.50,
        serverUptime = "14d 6h 32m"
    });
});

// Slow endpoint — demonstrates latency tracking
app.MapGet("/api/slow", async () =>
{
    await Task.Delay(Random.Shared.Next(300, 700));
    return new { message = "This was slow on purpose", delayMs = "300-700ms" };
});

// Fast endpoint
app.MapGet("/api/fast", () => new { message = "This was fast!", timestamp = DateTime.UtcNow });

// Error endpoint — demonstrates exception handler middleware
app.MapGet("/api/error", () =>
{
    throw new InvalidOperationException("This is a simulated production error for testing the exception handler middleware.");
});

// Auth endpoints (simulated)
app.MapGet("/auth/login", async (HttpContext ctx, string? user) =>
{
    var username = user ?? "demo";
    var role = username.Equals("admin", StringComparison.OrdinalIgnoreCase) ? "Admin" : "User";

    var claims = new List<Claim>
    {
        new(ClaimTypes.Name, username),
        new(ClaimTypes.Role, role),
        new(ClaimTypes.Email, $"{username}@example.com"),
        new("LoginTime", DateTime.UtcNow.ToString("O"))
    };

    var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
    await ctx.SignInAsync(new ClaimsPrincipal(identity));

    return Results.Ok(new
    {
        message = $"Logged in as {username}",
        role,
        hint = role == "Admin"
            ? "You can now access /api/orders and /api/admin/stats"
            : "You can now access /api/orders. Login as ?user=admin for admin access."
    });
});

app.MapGet("/auth/logout", async (HttpContext ctx) =>
{
    await ctx.SignOutAsync();
    return Results.Ok(new { message = "Logged out" });
});

app.MapGet("/auth/me", (HttpContext ctx) =>
{
    if (ctx.User.Identity?.IsAuthenticated != true)
        return Results.Unauthorized();

    return Results.Ok(new
    {
        user = ctx.User.Identity.Name,
        role = ctx.User.FindFirst(ClaimTypes.Role)?.Value,
        email = ctx.User.FindFirst(ClaimTypes.Email)?.Value,
        loginTime = ctx.User.FindFirst("LoginTime")?.Value
    });
});

app.MapGet("/auth/denied", () => Results.Json(
    new { error = "Access denied", message = "You don't have the required role" },
    statusCode: 403));

// Health check endpoint
app.MapHealthChecks("/health", new HealthCheckOptions
{
    ResponseWriter = async (context, report) =>
    {
        context.Response.ContentType = "application/json";
        await context.Response.WriteAsJsonAsync(new
        {
            status = report.Status.ToString(),
            checks = report.Entries.Select(e => new
            {
                name = e.Key,
                status = e.Value.Status.ToString(),
                description = e.Value.Description
            }),
            totalDuration = report.TotalDuration.TotalMilliseconds + "ms"
        });
    }
});

app.Run();
