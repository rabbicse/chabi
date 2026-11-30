// Succeeds once this server is the primary of the replica set, which it
// creates if there is none yet. The image's temporary first-run server has no
// replica set, so it never counts as healthy.
const admin = db.getSiblingDB("admin");
admin.auth("root", process.env.MONGO_INITDB_ROOT_PASSWORD);
try {
  rs.status();
} catch (e) {
  if (e.codeName === "NotYetInitialized") {
    rs.initiate({ _id: "rs0", members: [{ _id: 0, host: "mongodb:27017" }] });
  }
}
const hello = admin.hello();
quit(hello.setName === "rs0" && hello.isWritablePrimary ? 0 : 1);
