const ResearchDAO = require("../data/research-dao").ResearchDAO;
const needle = require("needle");
const {
    environmentalScripts
} = require("../../config/config");

function ResearchHandler(db) {
    "use strict";

    const researchDAO = new ResearchDAO(db);

    this.displayResearch = (req, res) => {

        // Fix A? — SSRF: не дозволяємо користувачу задавати довільний host.
        // Запит іде лише на фіксований дозволений провайдер котирувань,
        // symbol санітизується до набору безпечних символів.
        if (req.query.symbol) {
            const ALLOWED_BASE = "https://finance.yahoo.com/quote/";
            const symbol = String(req.query.symbol).replace(/[^A-Za-z0-9.\-]/g, "").slice(0, 16);
            const url = ALLOWED_BASE + encodeURIComponent(symbol);
            return needle.get(url, (error, newResponse, body) => {
                res.writeHead(200, { "Content-Type": "text/html" });
                res.write("<h1>The following is the stock information you requested.</h1>\n\n");
                if (!error && newResponse && newResponse.statusCode === 200 && body) {
                    res.write(typeof body === "string" ? body : String(body));
                }
                return res.end();
            });
        }

        return res.render("research", {
            environmentalScripts
        });
    };

}

module.exports = ResearchHandler;
