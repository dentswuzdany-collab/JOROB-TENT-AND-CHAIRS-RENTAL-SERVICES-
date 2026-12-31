function requireAuth(req, res, next) {
  if (!req.session.user) return res.redirect("/login");
  next();
}

function requireAdmin(req, res, next) {
  if (!req.session.user) return res.redirect("/login");

  if (req.session.user.role !== "admin") {
    return res.status(403).render("error", {
      title: "Access denied",
      message: "Administrator permission is required."
    });
  }

  next();
}

function asyncRoute(fn) {
  return (req, res, next) =>
    Promise.resolve(fn(req, res, next)).catch(next);
}

module.exports = { requireAuth, requireAdmin, asyncRoute };