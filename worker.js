export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/") {
      return new Response(
        "PUREEARNX Worker is running.",
        {
          status: 200,
          headers: {
            "Content-Type": "text/plain; charset=utf-8"
          }
        }
      );
    }

    if (url.pathname === "/api/status") {
      let database = false;
      let databaseError = null;

      try {
        await env.DB.prepare("SELECT 1").first();
        database = true;
      } catch (error) {
        databaseError = error.message;
      }

      return new Response(
        JSON.stringify({
          success: true,
          service: "PUREEARNX",
          worker: "online",
          database,
          databaseError
        }),
        {
          status: 200,
          headers: {
            "Content-Type": "application/json; charset=utf-8"
          }
        }
      );
    }

    return new Response(
      JSON.stringify({
        success: false,
        error: "Route not found"
      }),
      {
        status: 404,
        headers: {
          "Content-Type": "application/json; charset=utf-8"
        }
      }
    );
  }
};
