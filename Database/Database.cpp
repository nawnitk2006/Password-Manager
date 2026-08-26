#include "Database.h"

#include "../Encryption/Encryption.h"

#include <QDebug>
#include <QSqlError>


// ============================================================
// Constructor
// ============================================================

Database::Database()
{
    db = QSqlDatabase::addDatabase("QSQLITE");
    db.setDatabaseName("passwords.db");
}


// ============================================================
// Connect to SQLite database
// ============================================================

bool Database::connect()
{
    if (!db.open())
    {
        qDebug() << "Database connection failed:"
                 << db.lastError().text();

        return false;
    }

    qDebug() << "Database connected successfully.";

    return true;
}


// ============================================================
// Create database tables
// ============================================================

bool Database::createTables()
{
    QSqlQuery query(db);

    // --------------------------------------------------------
    // Credentials table
    // --------------------------------------------------------

    const QString credentialsSql = R"(
        CREATE TABLE IF NOT EXISTS credentials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            website TEXT NOT NULL,
            username TEXT NOT NULL,
            encrypted_password TEXT NOT NULL,
            nonce TEXT NOT NULL,
            tag TEXT NOT NULL
        )
    )";

    if (!query.exec(credentialsSql))
    {
        qDebug() << "Credentials table creation failed:"
                 << query.lastError().text();

        return false;
    }


    // --------------------------------------------------------
    // Authentication table
    // --------------------------------------------------------

    const QString authenticationSql = R"(
        CREATE TABLE IF NOT EXISTS authentication (
            id INTEGER PRIMARY KEY,
            salt TEXT NOT NULL,
            verification_hash TEXT NOT NULL
        )
    )";

    if (!query.exec(authenticationSql))
    {
        qDebug() << "Authentication table creation failed:"
                 << query.lastError().text();

        return false;
    }

    qDebug() << "Database tables are ready.";

    return true;
}


// ============================================================
// Set encryption key
// ============================================================

void Database::setEncryptionKey(
    const QByteArray& key)
{
    encryptionKey = key;

    qDebug() << "Encryption key set.";
}


// ============================================================
// Clear encryption key
// ============================================================

void Database::clearEncryptionKey()
{
    encryptionKey.fill('\0');
    encryptionKey.clear();

    qDebug() << "Encryption key cleared.";
}


// ============================================================
// Add encrypted password
// ============================================================

bool Database::addPassword(
    const PasswordEntry& entry)
{
    // AES-256 requires a 32-byte key.
    if (encryptionKey.size() != 32)
    {
        qDebug()
            << "Cannot add password:"
            << "encryption key is invalid.";

        return false;
    }


    // --------------------------------------------------------
    // Convert password to bytes
    // --------------------------------------------------------

    QByteArray plaintext =
        entry.getPassword().toUtf8();


    QByteArray ciphertext;
    QByteArray nonce;
    QByteArray tag;


    // --------------------------------------------------------
    // Encrypt password using AES-256-GCM
    // --------------------------------------------------------

    bool success = Encryption::encrypt(
        plaintext,
        encryptionKey,
        ciphertext,
        nonce,
        tag
    );


    if (!success)
    {
        qDebug()
            << "Password encryption failed.";

        return false;
    }


    // --------------------------------------------------------
    // Insert encrypted data into SQLite
    // --------------------------------------------------------

    QSqlQuery query(db);

    query.prepare(
        "INSERT INTO credentials "
        "(website, username, encrypted_password, nonce, tag) "
        "VALUES (:website, :username, :password, :nonce, :tag)"
    );


    query.bindValue(
        ":website",
        entry.getWebsite()
    );


    query.bindValue(
        ":username",
        entry.getUsername()
    );


    query.bindValue(
        ":password",
        ciphertext.toBase64()
    );


    query.bindValue(
        ":nonce",
        nonce.toBase64()
    );


    query.bindValue(
        ":tag",
        tag.toBase64()
    );


    if (!query.exec())
    {
        qDebug()
            << "Failed to add encrypted password:"
            << query.lastError().text();

        return false;
    }


    qDebug()
        << "Encrypted password added successfully.";

    return true;
}


// ============================================================
// Check whether master password exists
// ============================================================

bool Database::hasMasterPassword()
{
    QSqlQuery query(db);

    if (!query.exec(
        "SELECT COUNT(*) FROM authentication"
    ))
    {
        qDebug()
            << "Failed to check master password:"
            << query.lastError().text();

        return false;
    }


    if (query.next())
    {
        return query.value(0).toInt() > 0;
    }


    return false;
}


// ============================================================
// Save master password data
// ============================================================

bool Database::saveMasterPasswordData(
    const QByteArray& salt,
    const QByteArray& verificationHash)
{
    if (salt.isEmpty() ||
        verificationHash.isEmpty())
    {
        qDebug()
            << "Cannot save master password data:"
            << "invalid data.";

        return false;
    }


    QSqlQuery query(db);

    query.prepare(
        "INSERT OR REPLACE INTO authentication "
        "(id, salt, verification_hash) "
        "VALUES (1, :salt, :hash)"
    );


    query.bindValue(
        ":salt",
        salt.toBase64()
    );


    query.bindValue(
        ":hash",
        verificationHash.toBase64()
    );


    if (!query.exec())
    {
        qDebug()
            << "Failed to save master password data:"
            << query.lastError().text();

        return false;
    }


    qDebug()
        << "Master password data saved.";

    return true;
}


// ============================================================
// Load master password data
// ============================================================

bool Database::loadMasterPasswordData(
    QByteArray& salt,
    QByteArray& verificationHash)
{
    QSqlQuery query(db);

    query.prepare(
        "SELECT salt, verification_hash "
        "FROM authentication "
        "WHERE id = 1"
    );


    if (!query.exec())
    {
        qDebug()
            << "Failed to load master password data:"
            << query.lastError().text();

        return false;
    }


    if (!query.next())
    {
        qDebug()
            << "No master password data found.";

        return false;
    }


    salt = QByteArray::fromBase64(
        query.value("salt").toByteArray()
    );


    verificationHash =
        QByteArray::fromBase64(
            query.value(
                "verification_hash"
            ).toByteArray()
        );


    if (salt.isEmpty() ||
        verificationHash.isEmpty())
    {
        qDebug()
            << "Stored master password data is invalid.";

        return false;
    }


    qDebug()
        << "Master password data loaded.";

    return true;
}