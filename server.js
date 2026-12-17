"use strict";

const express = require("express");
const favicon = require("serve-favicon");
const bodyParser = require("body-parser");
const session = require("express-session");
const csrf = require("csurf"); // Fix A8 — CSRF protection
const consolidate = require("consolidate"); // Templating library adapter for Express
const swig = require("swig");
const helmet = require("helmet"); // Fix A5/A3 — security headers
const MongoClient = require("mongodb").MongoClient; // Driver for connecting to MongoDB
const http = require("http");
const marked = require("marked");
//const nosniff = require('dont-sniff-mimetype');
const app = express(); // Web framework to handle routing requests
const routes = require("./app/routes");
const { port, db, cookieSecret } = require("./config/config"); // Application config properties
/*
// Fix for A6-Sensitive Data Exposure
// Load keys for establishing secure HTTPS connection
const fs = require("fs");
const https = require("https");
const path = require("path");
const httpsOptions = {
    key: fs.readFileSync(path.resolve(__dirname, "./artifacts/cert/server.key")),
    cert: fs.readFileSync(path.resolve(__dirname, "./artifacts/cert/server.crt"))
};
*/

MongoClient.connect(db, (err, db) => {
    if (err) {
        console.log("Error: DB: connect");
        console.log(err);
        process.exit(1);
    }
    console.log(`Connected to the database`);

    // Fix A5/A3 — Security Misconfiguration: заголовки безпеки через helmet
    app.disable("x-powered-by");                 // прибираємо X-Powered-By
    app.use(helmet.frameguard());                // X-Frame-Options: SAMEORIGIN (anti-clickjacking)
    app.use(helmet.noSniff());                   // X-Content-Type-Options: nosniff
    app.use(helmet.hsts({ force: true }));       // Strict-Transport-Security
    app.use(helmet.xssFilter());                 // X-XSS-Protection
    app.use(helmet.contentSecurityPolicy({
        directives: {
            defaultSrc: ["'self'"],
            scriptSrc: ["'self'"],
            styleSrc: ["'self'", "'unsafe-inline'"],
            frameAncestors: ["'none'"]
        }
    }));

    // Adding/ remove HTTP Headers for security
    app.use(favicon(__dirname + "/app/assets/favicon.ico"));

    // Express middleware to populate "req.body" so we can access POST variables
    app.use(bodyParser.json());
    app.use(bodyParser.urlencoded({
        // Mandatory in Express v4
        extended: false
    }));

    // Enable session management using express middleware
    app.use(session({
        // genid: (req) => {
        //    return genuuid() // use UUIDs for session IDs
        //},
        secret: cookieSecret,
        // Both mandatory in Express v4
        saveUninitialized: true,
        resave: true,
        // Fix A5 — родова назва cookie, щоб не розкривати технологію (connect.sid)
        name: "sessionId",
        // Fix A3 — cookie недоступна з JS; sameSite як додатковий захист від CSRF
        cookie: {
            httpOnly: true,
            sameSite: "lax"
            // secure: true — вмикається разом із HTTPS
        }
    }));

    // Fix A8 — CSRF: токен для усіх форм, що змінюють стан
    app.use(csrf());
    app.use((req, res, next) => {
        res.locals.csrftoken = req.csrfToken();
        next();
    });

    // Register templating engine
    app.engine(".html", consolidate.swig);
    app.set("view engine", "html");
    app.set("views", `${__dirname}/app/views`);
    // Fix for A5 - Security MisConfig
    // TODO: make sure assets are declared before app.use(session())
    app.use(express.static(`${__dirname}/app/assets`));


    // Initializing marked library
    // Fix for A06:2021 - Vulnerable and Outdated Components (CVE-2016-10531,
    // CVE-2017-1000427): marked 0.3.5 "sanitize:true" could be bypassed and is
    // removed upstream. We rely on template auto-escaping (below) for output
    // safety instead of marked's deprecated sanitizer.
    app.locals.marked = marked;

    // Application routes
    routes(app, db);

    // Template system setup
    swig.setDefaults({
        // Fix for A03:2021 - Injection (Stored/Reflected XSS, CWE-79):
        // enable template auto-escaping so every {{ value }} is HTML-encoded.
        // Trusted server-generated HTML (e.g. environmentalScripts) is marked
        // explicitly with the |safe filter in the templates.
        autoescape: true
    });

    // Insecure HTTP connection
    http.createServer(app).listen(port, () => {
        console.log(`Express http server listening on port ${port}`);
    });

    /*
    // Fix for A6-Sensitive Data Exposure
    // Use secure HTTPS protocol
    https.createServer(httpsOptions, app).listen(port, () => {
        console.log(`Express http server listening on port ${port}`);
    });
    */

});
