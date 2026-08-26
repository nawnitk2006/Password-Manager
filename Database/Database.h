#ifndef DATABASE_H
#define DATABASE_H

#include <QSqlDatabase>
#include <QSqlQuery>
#include <QByteArray>

#include "../PasswordEntry/PasswordEntry.h"

class Database
{
public:

    Database();

    bool connect();

    bool createTables();

    // --------------------------------------------------------
    // Encryption key
    // --------------------------------------------------------

    void setEncryptionKey(
        const QByteArray& key
    );

    void clearEncryptionKey();

    // --------------------------------------------------------
    // Password operations
    // --------------------------------------------------------

    bool addPassword(
        const PasswordEntry& entry
    );

    // --------------------------------------------------------
    // Master password operations
    // --------------------------------------------------------

    bool hasMasterPassword();

    bool saveMasterPasswordData(
        const QByteArray& salt,
        const QByteArray& verificationHash
    );

    bool loadMasterPasswordData(
        QByteArray& salt,
        QByteArray& verificationHash
    );

private:

    QSqlDatabase db;

    QByteArray encryptionKey;
};

#endif