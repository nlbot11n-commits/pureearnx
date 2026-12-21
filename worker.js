const APP_NAME = "PUREEARNX";

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Content-Type",
      "Access-Control-Allow-Methods": "GET,POST,PUT,DELETE,OPTIONS"
    }
  });
}

function html(content, status = 200) {
  return new Response(content, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8"
    }
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // ---------------------------------------------------------
    // CORS PREFLIGHT
    // ---------------------------------------------------------
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Headers": "Content-Type",
          "Access-Control-Allow-Methods": "GET,POST,PUT,DELETE,OPTIONS"
        }
      });
    }

    // ---------------------------------------------------------
    // API STATUS
    // ---------------------------------------------------------
    if (url.pathname === "/api/status") {
      let database = false;

      try {
        await env.DB
          .prepare("SELECT 1")
          .first();

        database = true;
      } catch (error) {
        database = false;
      }

      return json({
        success: true,
        service: `${APP_NAME} API`,
        database,
        status: database ? "online" : "database_error"
      });
    }

    // ---------------------------------------------------------
    // BASIC APP INFO
    // ---------------------------------------------------------
    if (url.pathname === "/api") {
      return json({
        success: true,
        app: APP_NAME,
        version: "1.0.0",
        message: "PUREEARNX API is running."
      });
    }

    // ---------------------------------------------------------
    // HOME
    // ---------------------------------------------------------
    if (url.pathname === "/") {
      return html(`
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta
    name="viewport"
    content="width=device-width,initial-scale=1"
  >
  <meta name="theme-color" content="#ff7a00">
  <title>${APP_NAME}</title>

  <style>
    * {
      box-sizing: border-box;
    }

    body {
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
      font-family: Arial, sans-serif;
      background: #f5f7fb;
      color: #172033;
    }

    .card {
      width: 100%;
      max-width: 480px;
      background: #ffffff;
      border-radius: 22px;
      padding: 32px 24px;
      text-align: center;
      box-shadow: 0 12px 40px rgba(0,0,0,.08);
    }

    .logo {
      width: 72px;
      height: 72px;
      margin: 0 auto 18px;
      border-radius: 20px;
      display: flex;
      align-items: center;
      justify-content: center;
      background: #ff7a00;
      color: white;
      font-size: 28px;
      font-weight: 800;
    }

    h1 {
      margin: 0 0 10px;
      font-size: 30px;
    }

    p {
      margin: 8px 0;
      color: #667085;
      line-height: 1.6;
    }

    .status {
      display: inline-block;
      margin-top: 18px;
      padding: 10px 16px;
      border-radius: 999px;
      background: #ecfdf3;
      color: #067647;
      font-weight: 700;
    }
  </style>
</head>

<body>

  <main class="card">
    <div class="logo">PX</div>

    <h1>PUREEARNX</h1>

    <p>
      Community earning and task platform.
    </p>

    <p>
      The platform foundation is online.
    </p>

    <div class="status">
      API Ready
    </div>
  </main>

</body>
</html>
      `);
    }

    // ---------------------------------------------------------
    // 404
    // ---------------------------------------------------------
    return json({
      success: false,
      error: "Route not found"
    }, 404);
  }
};
