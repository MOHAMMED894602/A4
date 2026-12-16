const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");
const { test, before, after, beforeEach } = require("node:test");
const fs = require("node:fs");

let testEnv;
const PROJECT_ID = process.env.GCP_PROJECT || "demo-no-project";
const ALICE_UID = "alice_123";
const BOB_UID = "bob_456";
const OWNER_UID = "owner_789";
const OWNER_EMAIL = "am7144001@gmail.com";

const [emulatorHost, emulatorPortStr] = (
  process.env.FIRESTORE_EMULATOR_HOST || "127.0.0.1:8085"
).split(":");
const emulatorPort = parseInt(emulatorPortStr, 10);

function sampleInputMap() {
  return {
    customer: "مؤسسة النور",
    books: "10",
    ops: "50",
    copies: "1",
    colors: "1",
    sheetW: "100",
    sheetH: "70",
    itemW: "25",
    itemH: "17",
    piecesPerSheet: "16",
    origReam: "22500",
    copyReam: "22500",
    reamSheets: "500",
    waste: "5",
    printMin: "1500",
    printRate: "1",
    binding: "150",
    plate: "700",
    trip: "1000",
    cut: "500",
    profit: "30",
  };
}

before(async () => {
  const rules = fs.readFileSync("./firestore.rules", "utf8");
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules,
      host: emulatorHost,
      port: emulatorPort,
    },
  });
});

after(async () => {
  if (testEnv) await testEnv.cleanup();
});

beforeEach(async () => {
  if (testEnv) await testEnv.clearFirestore();
});

test("Unauthenticated users cannot read or write any collection", async () => {
  const db = testEnv.unauthenticatedContext().firestore();
  await assertFails(db.collection("users").doc(ALICE_UID).collection("orders").get());
  await assertFails(db.collection("owner_orders").get());
  await assertFails(db.collection("owner_config").doc("portal").get());
});

test("User backup: owner can create, update, and list own orders; cross-user denied", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID, {
    email: "alice@example.com",
    email_verified: true,
  }).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID, {
    email: "bob@example.com",
    email_verified: true,
  }).firestore();

  const past = new Date(Date.now() - 5000);
  const orderRef = aliceDb.collection("users").doc(ALICE_UID).collection("orders").doc("1001");

  await assertSucceeds(
    orderRef.set({
      userId: ALICE_UID,
      localOrderId: 1001,
      dateText: "2026/12/15",
      customer: "مؤسسة النور",
      books: 10,
      operations: 500,
      totalPull: 1000,
      sale: 12000,
      unit: 1200,
      inputData: sampleInputMap(),
      createdAt: past,
      updatedAt: past,
    })
  );

  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).collection("orders").get()
  );

  await assertFails(
    bobDb.collection("users").doc(ALICE_UID).collection("orders").get()
  );
  await assertFails(
    bobDb.collection("users").doc(ALICE_UID).collection("orders").doc("1001").get()
  );
});

test("Owner orders: user can submit pending order and query own; cannot list all or impersonate", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID, {
    email: "alice@example.com",
    email_verified: true,
  }).firestore();
  const ownerDb = testEnv.authenticatedContext(OWNER_UID, {
    email: OWNER_EMAIL,
    email_verified: true,
  }).firestore();
  const spoofedOwnerDb = testEnv.authenticatedContext("spoof_1", {
    email: OWNER_EMAIL,
    email_verified: false,
  }).firestore();

  const past = new Date(Date.now() - 5000);
  const docId = `${ALICE_UID}_1001`;

  await assertSucceeds(
    aliceDb.collection("owner_orders").doc(docId).set({
      userId: ALICE_UID,
      senderEmail: "alice@example.com",
      senderName: "Alice",
      localOrderId: 1001,
      dateText: "2026/12/15",
      customer: "مؤسسة النور",
      books: 10,
      operations: 500,
      totalPull: 1000,
      sale: 12000,
      unit: 1200,
      inputData: sampleInputMap(),
      status: "pending",
      ownerNote: "",
      createdAt: past,
      updatedAt: past,
    })
  );

  // User cannot escalate status or list all orders
  await assertFails(
    aliceDb.collection("owner_orders").doc(docId).update({
      status: "completed",
      updatedAt: new Date(Date.now() - 1000),
    })
  );
  await assertFails(aliceDb.collection("owner_orders").get());
  await assertSucceeds(
    aliceDb.collection("owner_orders").where("userId", "==", ALICE_UID).get()
  );

  // Unverified owner email spoof must fail
  await assertFails(spoofedOwnerDb.collection("owner_orders").get());

  // Verified owner can list all orders and update status/note
  await assertSucceeds(ownerDb.collection("owner_orders").get());
  await assertSucceeds(
    ownerDb.collection("owner_orders").doc(docId).update({
      status: "in_progress",
      ownerNote: "جاري الطباعة",
      updatedAt: new Date(Date.now() - 1000),
    })
  );
});

test("Owner config: strictly restricted to verified owner email", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID, {
    email: "alice@example.com",
    email_verified: true,
  }).firestore();
  const ownerDb = testEnv.authenticatedContext(OWNER_UID, {
    email: OWNER_EMAIL,
    email_verified: true,
  }).firestore();
  const past = new Date(Date.now() - 5000);

  await assertFails(
    aliceDb.collection("owner_config").doc("portal").set({
      username: "770602306",
      saltBase64: "abcdefghijklmnop",
      passwordHashBase64: "0123456789abcdef0123456789abcdef",
      createdAt: past,
      updatedAt: past,
    })
  );

  await assertSucceeds(
    ownerDb.collection("owner_config").doc("portal").set({
      username: "770602306",
      saltBase64: "abcdefghijklmnop",
      passwordHashBase64: "0123456789abcdef0123456789abcdef",
      createdAt: past,
      updatedAt: past,
    })
  );
});

test("User suspension: user cannot self-suspend/unsuspend; owner can suspend and block writes", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID, {
    email: "alice@example.com",
    email_verified: true,
  }).firestore();
  const ownerDb = testEnv.authenticatedContext(OWNER_UID, {
    email: OWNER_EMAIL,
    email_verified: true,
  }).firestore();
  const past = new Date(Date.now() - 5000);

  // User creates active profile
  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).set({
      userId: ALICE_UID,
      email: "alice@example.com",
      displayName: "Alice",
      suspended: false,
      suspendReason: "",
      lastSeenAt: past,
      createdAt: past,
      updatedAt: past,
    })
  );

  // User cannot list all users
  await assertFails(aliceDb.collection("users").get());

  // Owner lists users and suspends Alice
  await assertSucceeds(ownerDb.collection("users").get());
  await assertSucceeds(
    ownerDb.collection("users").doc(ALICE_UID).update({
      suspended: true,
      suspendReason: "يرجى مراجعة المطبعة",
      updatedAt: new Date(Date.now() - 1000),
    })
  );

  // Alice cannot unsuspend herself
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).update({
      suspended: false,
      suspendReason: "",
      updatedAt: new Date(Date.now() - 500),
    })
  );

  // Suspended Alice cannot write backup orders or submit orders to owner
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).collection("orders").doc("1002").set({
      userId: ALICE_UID,
      localOrderId: 1002,
      dateText: "2026/12/15",
      customer: "Suspended Test",
      books: 5,
      operations: 250,
      totalPull: 500,
      sale: 5000,
      unit: 1000,
      inputData: sampleInputMap(),
      createdAt: past,
      updatedAt: past,
    })
  );
});
