import {
  AuthenticationResponseJSON,
  AuthenticatorTransportFuture,
  generateAuthenticationOptions,
  generateRegistrationOptions,
  RegistrationResponseJSON,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import base64url from "base64url";
import express from "express";
import { Collection, Db, MongoClient, ObjectId } from "mongodb";
import morgan from "morgan";
import swaggerUi from "swagger-ui-express";

const app = express();
app.use(express.json());
app.use(express.static("./public"));
app.use(morgan("dev"));

app.use(
  "/swagger",
  swaggerUi.serve,
  swaggerUi.setup(require("./swagger.json"))
);

// MongoDB connection
const MONGODB_URI = process.env.MONGODB_URI || "mongodb://localhost:27017";
const DB_NAME = process.env.DB_NAME || "webauthn_app";

let db: Db;
let usersCollection: Collection<UserDocument>;
let credentialsCollection: Collection<CredentialDocument>;

// Types for MongoDB documents
interface UserDocument {
  _id?: ObjectId;
  id: string;
  username: string;
  currentChallenge?: string;
  createdAt: Date;
  updatedAt: Date;
}

interface CredentialDocument {
  _id?: ObjectId;
  id: string;
  userId: string;
  publicKey: Uint8Array;
  counter: number;
  transports?: AuthenticatorTransportFuture[];
}

// WebAuthn configuration
export const rpName = "SimpleWebAuthn Example";
export const rpID = "p577cvpt-8000.asse.devtunnels.ms";
export const origin = [
  "https://p577cvpt-8000.asse.devtunnels.ms",
  "android:apk-key-hash:UsVCk0wZCQu0d3a6A4ghOPeWJs353xj_joPWYH2M5Ns",
];

// Initialize MongoDB connection
async function initDatabase() {
  try {
    const client = new MongoClient(MONGODB_URI);
    await client.connect();
    db = client.db(DB_NAME);

    usersCollection = db.collection<UserDocument>("users");
    credentialsCollection = db.collection<CredentialDocument>("credentials");

    // Create indexes for better performance
    await usersCollection.createIndex({ id: 1 }, { unique: true });
    await usersCollection.createIndex({ username: 1 }, { unique: true });
    await credentialsCollection.createIndex({ id: 1 }, { unique: true });
    await credentialsCollection.createIndex({ userId: 1 });

    console.log("Connected to MongoDB successfully");
  } catch (error) {
    console.error("Failed to connect to MongoDB:", error);
    process.exit(1);
  }
}

// User management functions
async function findUserByUsername(
  username: string
): Promise<UserDocument | null> {
  return await usersCollection.findOne({ username });
}

async function findUserById(id: string): Promise<UserDocument | null> {
  return await usersCollection.findOne({ id });
}

async function createUser(username: string): Promise<UserDocument> {
  const user: UserDocument = {
    id: generateUserId(),
    username,
    createdAt: new Date(),
    updatedAt: new Date(),
  };

  await usersCollection.insertOne(user);
  return user;
}

async function updateUserChallenge(
  userId: string,
  challenge: string
): Promise<void> {
  await usersCollection.updateOne(
    { id: userId },
    {
      $set: {
        currentChallenge: challenge,
        updatedAt: new Date(),
      },
    }
  );
}

// Credential management functions
async function findCredentialById(
  id: string
): Promise<CredentialDocument | null> {
  return await credentialsCollection.findOne({ id });
}

async function findCredentialsByUserId(
  userId: string
): Promise<CredentialDocument[]> {
  return await credentialsCollection.find({ userId }).toArray();
}

async function createCredential(
  credentialData: Omit<CredentialDocument, "_id" | "createdAt" | "updatedAt">
): Promise<CredentialDocument> {
  await credentialsCollection.insertOne(credentialData);
  return credentialData;
}

async function updateCredentialCounter(
  credentialId: string,
  counter: number
): Promise<void> {
  await credentialsCollection.updateOne(
    { id: credentialId },
    {
      $set: {
        counter,
        updatedAt: new Date(),
      },
    }
  );
}

// Utility functions
function generateUserId(): string {
  return new ObjectId().toHexString();
}

// Routes
app.post("/generate-registration-options", async (req, res) => {
  try {
    const { username } = req.body;

    if (!username) {
      return res.status(400).json({ error: "Username is required" });
    }

    // Check if user already exists
    let user = await findUserByUsername(username);
    if (!user) {
      user = await createUser(username);
    }

    // Get existing credentials for the user
    const userCredentials = await findCredentialsByUserId(user.id);

    const excludeCredentials = userCredentials.map((cred) => ({
      id: cred.id,
      type: "public-key",
      transports: cred.transports,
    }));

    const options = await generateRegistrationOptions({
      rpName,
      rpID,
      userName: user.username,
      attestationType: "none",
      excludeCredentials,
      authenticatorSelection: {
        residentKey: "preferred",
        userVerification: "required",
      },
      supportedAlgorithmIDs: [-7, -257],
    });

    // Store challenge for verification
    await updateUserChallenge(user.id, options.challenge);

    const response = {
      ...options,
      user: {
        id: user.id,
        name: user.username,
        displayName: user.username,
      },
    };
    console.log("====================================");
    console.log("/generate-registration-options");
    console.log(response);
    console.log("====================================");
    res.json(response);
  } catch (error) {
    console.error("Error generating registration options:", error);
    res.status(500).json({ error: "Failed to generate registration options" });
  }
});

app.post("/verify-registration", async (req, res) => {
  try {
    const body: RegistrationResponseJSON = req.body;
    const { username } = req.body;

    if (!username) {
      console.log("Username is required");
      return res.status(400).json({ error: "Username is required" });
    }

    const user = await findUserByUsername(username);
    if (!user || !user.currentChallenge) {
      console.log("User not found or no challenge set");
      return res
        .status(400)
        .json({ error: "User not found or no challenge set" });
    }

    const verification = await verifyRegistrationResponse({
      response: body,
      expectedChallenge: user.currentChallenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      requireUserVerification: false,
    });

    if (verification.verified && verification.registrationInfo) {
      const { credential } = verification.registrationInfo;

      // Save credential to database
      await createCredential({
        id: credential.id,
        publicKey: credential.publicKey,
        counter: credential.counter,
        transports: body.response.transports,
        userId: user.id,
      });

      // Clear challenge
      await updateUserChallenge(user.id, "");
    }

    console.log("====================================");
    console.log("/verify-registration");
    console.log(verification);
    console.log("====================================");

    res.json({ verified: verification.verified });
  } catch (error) {
    console.error("Error verifying registration:", error);
    res.status(500).json({ error: "Failed to verify registration" });
  }
});

app.post("/generate-authentication-options", async (req, res) => {
  try {
    const { username } = req.body;

    if (!username) {
      return res.status(400).json({ error: "Username is required" });
    }

    const user = await findUserByUsername(username);
    if (!user) {
      return res.status(400).json({ error: "User not found" });
    }

    // Get user's credentials
    const userCredentials = await findCredentialsByUserId(user.id);

    if (userCredentials.length === 0) {
      return res.status(400).json({ error: "No credentials found for user" });
    }

    const allowCredentials = userCredentials.map((cred) => ({
      id: cred.id,
      type: "public-key",
      transports: cred.transports,
    }));

    console.log("====================================");
    console.log(allowCredentials);
    console.log("====================================");

    const options = await generateAuthenticationOptions({
      rpID,
      allowCredentials,
      userVerification: "preferred",
    });

    // Store challenge for verification
    await updateUserChallenge(user.id, options.challenge);

    res.json(options);
  } catch (error) {
    console.error("Error generating authentication options:", error);
    res
      .status(500)
      .json({ error: "Failed to generate authentication options" });
  }
});

app.post("/verify-authentication", async (req, res) => {
  try {
    const body: AuthenticationResponseJSON = req.body;
    const { username } = req.body;

    console.log("====================================");
    console.log(body);
    console.log("====================================");

    if (!username) {
      console.log("⚠️ Username is required");
      return res.status(400).json({ error: "Username is required" });
    }

    const user = await findUserByUsername(username);
    if (!user || !user.currentChallenge) {
      console.log("⚠️ User not found or no challenge set");
      return res
        .status(400)
        .json({ error: "User not found or no challenge set" });
    }

    const credential = await findCredentialById(body.id);
    if (!credential) {
      console.log("⚠️ Credential not found");
      return res.status(400).json({ error: "Credential not found" });
    }

    const verification = await verifyAuthenticationResponse({
      response: body,
      expectedChallenge: user.currentChallenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      credential: {
        id: base64url.toBuffer(credential.id).toString(),
        publicKey: new Uint8Array(credential.publicKey.buffer),
        counter: credential.counter,
        transports: credential.transports,
      },
      requireUserVerification: true,
    });

    console.log("====================================");
    console.log(verification.authenticationInfo);
    console.log("====================================");

    if (verification.verified) {
      // Update counter
      await updateCredentialCounter(
        credential.id,
        verification.authenticationInfo.newCounter
      );

      // Clear challenge
      await updateUserChallenge(user.id, "");
    }

    res.json({
      verified: verification.verified,
      user: verification.verified
        ? { id: user.id, username: user.username }
        : null,
    });
  } catch (error) {
    console.error("Error verifying authentication:", error);
    res.status(500).json({ error: "Failed to verify authentication" });
  }
});

// Start server
const PORT = process.env.PORT || 8000;

initDatabase()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Server started`);
      console.log(`Local: http://localhost:${PORT}`);
      console.log(`Visit https://${rpID}`);
    });
  })
  .catch((error) => {
    console.error("Failed to start server:", error);
    process.exit(1);
  });
