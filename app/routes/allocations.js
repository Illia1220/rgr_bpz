const AllocationsDAO = require("../data/allocations-dao").AllocationsDAO;
const {
    environmentalScripts
} = require("../../config/config");

function AllocationsHandler(db) {
    "use strict";

    const allocationsDAO = new AllocationsDAO(db);

    this.displayAllocations = (req, res, next) => {
        // Fix A4 — IDOR: беремо userId із сесії, а не з URL. Параметр у шляху
        // дозволяємо лише якщо він збігається з власним id (інакше — заборона).
        const sessionUserId = req.session.userId;
        if (req.params.userId && parseInt(req.params.userId, 10) !== parseInt(sessionUserId, 10)) {
            return res.status(403).render("error-template", {
                error: "Access denied: ви можете переглядати лише власні розподіли.",
                environmentalScripts
            });
        }
        const userId = sessionUserId;
        const {
            threshold
        } = req.query;

        allocationsDAO.getByUserIdAndThreshold(userId, threshold, (err, allocations) => {
            if (err) return next(err);
            return res.render("allocations", {
                userId,
                allocations,
                environmentalScripts
            });
        });
    };
}

module.exports = AllocationsHandler;
