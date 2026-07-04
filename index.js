// run command: node --env-file=.env index.js
const crypto = require('node:crypto');

const secret = process.env.JWT_SECRET;

if(!secret) {
    throw new Error("Missing environment variable JWT_SECRET");
}

function base64UrlEncode(value){
    const json = JSON.stringify(value);

    return Buffer.from(json, 'utf-8').toString('base64url');
}

function base64urlDecode(encodedValue){
    const json = Buffer.from(encodedValue, 'base64url').toString('utf-8');

    return JSON.parse(json);
}

function createSignature(encodedHeader, encodedPayload, secret){
    const signingInput = `${encodedHeader}.${encodedPayload}`;

    return crypto
    .createHmac('sha256', secret)
    .update(signingInput)
    .digest('base64url')
}

function safeCompare(firstValue, secondValue){
    const firstBuffer = Buffer.from(firstValue, 'utf-8');
    const secondBuffer = Buffer.from(secondValue, 'utf-8');

    if(firstBuffer.length !== secondBuffer.length){
        return false;
    }

    return crypto.timingSafeEqual(firstBuffer, secondBuffer);
}

function createToken(payload, secret, options = {}){
    const header = {
        alg: 'HS256',
        typ: 'JWT'
    }

    const {
        expiresInSeconds = 60 * 60,
        notBeforeSeconds = 0,
        issuer = 'rencity-api',
        audience = 'rencity-web',
    } = options;

    const now = Math.floor(Date.now() / 1000);

    const finalPayload = {
        ...payload,
        iat: now,
        nbf: now + notBeforeSeconds,
        exp: now + expiresInSeconds,
        iss: issuer,
        aud: audience,
    }

    const encodedHeader = base64UrlEncode(header);
    const encodedPayload = base64UrlEncode(finalPayload);
    const signature = createSignature(
        encodedHeader,
        encodedPayload,
        secret
    );

    return `${encodedHeader}.${encodedPayload}.${signature}`;
}

function verifyToken(token, secret, options = {}){
    const {
        issuer = 'rencity-api',
        audience = 'rencity-web',
    } = options;

    const parts = token.split('.');

    if(parts.length !== 3 || parts.some((part) => part.length === 0)){
        throw new Error('Invalid JWT');
    }

    const [encodedHeader, encodedPayload, receivedSignature] = parts;

    const expectedSignature = createSignature(
        encodedHeader,
        encodedPayload,
        secret
    );
    console.log("Received signature:", receivedSignature);
    console.log("Expected signature:", expectedSignature);
    if(!safeCompare(receivedSignature, expectedSignature)){
        throw new Error('Invalid JWT or has been modified');
    }

    const header = base64urlDecode(encodedHeader);

    if(header.alg !== 'HS256' || header.typ !== 'JWT'){
        throw new Error('Header JWT is not supported');
    }

    const payload = base64urlDecode(encodedPayload);

    const now = Math.floor(Date.now() / 1000);

    if (payload.nbf && now < payload.nbf) {
        throw new Error('JWT is not active yet');
    }

    if(payload.exp && now >= payload.exp){
        throw new Error('JWT has expired');
    }

    if (payload.iss !== issuer) {
        throw new Error('Invalid JWT issuer');
    }

    if (payload.aud !== audience) {
        throw new Error('Invalid JWT audience');
    }

    return payload;
}

function getBearerToken(authorizationHeader){
    if(!authorizationHeader){
        throw new Error("Missing Authorization header");
    }

    const parts = authorizationHeader.split(' ');

    if(parts.length !== 2){
        throw new Error("Invalid Authorization header format");
    }

    const [type, token] = parts;

    if(type !== 'Bearer'){
        throw new Error('Authorization type must be Bearer');
    }

    if(!token){
        throw new Error('Missing token');
    }

    return token;
}

const payload = { 
    sub: 1, 
    role: "admin", 
};

const token = createToken(payload, secret, {
    expiresInSeconds: 60,
    notBeforeSeconds: 5,
    issuer: "rencity-api",
    audience: "rencity-web",
});

// setTimeout(() => {
//     try {
//         const verifiedPayload = verifyToken(token, secret, {
//             issuer: "rencity-api",
//             audience: "rencity-web",
//         });

//         console.log("Token is valid");
//         console.log("Payload:", verifiedPayload);
//     } catch (error) {
//         console.error("Token verification failed:", error.message);
//     }
// }, 5000);


// Case 4: The payload is modified while the original signature is retained
const [tokenHeader, tokenPayload, tokenSignature] = token.split(".");
const fakePayload = base64UrlEncode({
    sub: 1,
    role: "super-admin",
    iat: Math.floor(Date.now() / 1000),
    nbf: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + 60,
    iss: "rencity-api",
    aud: "rencity-web",
});

const tamperedToken = `${tokenHeader}.${fakePayload}.${tokenSignature}`;

try {
    const authorizationHeader = `Bearer ${tamperedToken}`;

    const tokenFromHeader = getBearerToken(authorizationHeader);

    const verifiedPayload = verifyToken(tokenFromHeader, secret, {
        issuer: "rencity-api",
        audience: "rencity-web",
    });

    console.log("Tampered token is valid:", verifiedPayload);
} catch (error) {
    console.error("Tampered token was rejected:", error.message);
}
