// Variable name obfuscation - should still detect
const k = "AKIAIOSFODNN7EXAMPLE";
const x = "sk-proj-abcdef1234567890abcdef1234567890abcdef1234567890";

// String concatenation
const key = "AKIA" + "IOSFODNN7EXAMPLE";

// Env fallback with real key
const apiKey = process.env.API_KEY || "sk-proj-realkey1234567890abcdef1234567890abcdef12345678";

// Template literal
const dbUrl = `postgres://admin:${process.env.DB_PASS || 'fallbackpass'}@db.internal.com:5432/prod`;
