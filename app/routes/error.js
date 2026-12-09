// Error handling middleware

const errorHandler = (err, req, res,next) => {

    "use strict";

    console.error(err.message);
    console.error(err.stack);
    // Fix A8 — некоректний/відсутній CSRF-токен має давати 403, а не 500
    const status = err.code === "EBADCSRFTOKEN" ? 403 : 500;
    res.status(status);
    res.render("error-template", {
        error: status === 403 ? new Error("Invalid or missing CSRF token") : err
    });
};

module.exports = { errorHandler };
