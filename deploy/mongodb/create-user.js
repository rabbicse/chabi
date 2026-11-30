// Runs once, when the database is first created. Chabi's user can use its own
// database and nothing else.
db.getSiblingDB("chabi").createUser({
  user: "chabi",
  pwd: process.env.CHABI_MONGO_PASSWORD,
  roles: [{ role: "readWrite", db: "chabi" }],
});
