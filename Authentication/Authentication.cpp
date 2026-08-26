#include "Authentication.h"

#include "../Encryption/Encryption.h"

#include <QDebug>

Authentication::Authentication()
{
}


// ============================================================
// Create master password
// ============================================================

bool Authentication::createMasterPassword(
    const QString& password)
{
    if (password.isEmpty())
    {
        qDebug() << "Master password cannot be empty.";
        return false;
    }

    // Generate a random 16-byte salt.
    salt = Encryption::generateRandomBytes(16);

    if (salt.isEmpty())
    {
        qDebug() << "Failed to generate master password salt.";
        return false;
    }

    // Derive the 256-bit key.
    verificationHash =
        generateVerificationHash(password);

    if (verificationHash.isEmpty())
    {
        qDebug() << "Failed to generate verification hash.";
        return false;
    }

    qDebug() << "Master password created successfully.";

    return true;
}


// ============================================================
// Verify master password
// ============================================================

bool Authentication::verifyMasterPassword(
    const QString& password)
{
    if (password.isEmpty())
    {
        return false;
    }

    if (salt.isEmpty() ||
        verificationHash.isEmpty())
    {
        qDebug() << "No stored master password data.";
        return false;
    }

    QByteArray enteredHash =
        generateVerificationHash(password);

    if (enteredHash.isEmpty())
    {
        return false;
    }

    if (enteredHash == verificationHash)
    {
        qDebug() << "Master password verified successfully.";

        return true;
    }

    qDebug() << "Incorrect master password.";

    return false;
}


// ============================================================
// Get encryption key
// ============================================================

QByteArray Authentication::getEncryptionKey() const
{
    return verificationHash;
}


// ============================================================
// Get salt
// ============================================================

QByteArray Authentication::getSalt() const
{
    return salt;
}


// ============================================================
// Get verification hash
// ============================================================

QByteArray Authentication::getVerificationHash() const
{
    return verificationHash;
}


// ============================================================
// Load stored authentication data
// ============================================================

void Authentication::setStoredData(
    const QByteArray& storedSalt,
    const QByteArray& storedVerificationHash)
{
    salt = storedSalt;
    verificationHash = storedVerificationHash;
}


// ============================================================
// Generate PBKDF2 verification value
// ============================================================

QByteArray Authentication::generateVerificationHash(
    const QString& password)
{
    return Encryption::deriveKey(
        password,
        salt
    );
}