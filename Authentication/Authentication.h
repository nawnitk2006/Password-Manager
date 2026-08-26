#ifndef AUTHENTICATION_H
#define AUTHENTICATION_H

#include <QString>
#include <QByteArray>

class Authentication
{
private:
    QByteArray salt;
    QByteArray verificationHash;

public:
    Authentication();

    bool createMasterPassword(
        const QString& password
    );

    bool verifyMasterPassword(
        const QString& password
    );

    QByteArray getEncryptionKey() const;

    QByteArray getSalt() const;
    QByteArray getVerificationHash() const;

    void setStoredData(
        const QByteArray& salt,
        const QByteArray& verificationHash
    );

private:
    QByteArray generateVerificationHash(
        const QString& password
    );
};

#endif