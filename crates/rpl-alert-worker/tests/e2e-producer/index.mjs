// TEST-ONLY stand-in producer for scripts/e2e.sh: a Worker whose tail consumer is the alert
// Worker (wrangler.jsonc), so its invocations reach the real `tail` handler under `wrangler dev`.
// `POST /next-run` (a JSON array of {level, text}, or {"throw": "message"}) sets what the next
// Cron Trigger invocation logs; `POST /emit` logs such lines in the request itself.

let nextRun = [];

function emit(lines) {
    for (const l of lines) {
        if (l.throw !== undefined) {
            throw new Error(l.throw);
        }
        const fn = { error: console.error, warn: console.warn, info: console.info }[l.level] ?? console.log;
        fn(l.text);
    }
}

export default {
    async fetch(request, env) {
        const url = new URL(request.url);
        if (url.pathname === "/__test/tail") {
            return env.ALERT.fetch(request);
        }
        if (request.method === "POST" && url.pathname === "/next-run") {
            nextRun = await request.json();
            return new Response("ok\n");
        }
        if (request.method === "POST" && url.pathname === "/emit") {
            emit(await request.json());
            return new Response("ok\n");
        }
        return new Response("not found\n", { status: 404 });
    },
    async scheduled() {
        const lines = nextRun;
        nextRun = [];
        emit(lines);
    },
};
