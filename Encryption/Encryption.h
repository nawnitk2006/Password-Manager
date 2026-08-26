#ifndef ENCRYPTION_H
#define ENCRYPTION_H

#include <QByteArray>
#include <QString>

class Encryption
{
public:
    static QByteArray generateRandomBytes(int size);

    static QByteArray deriveKey(
        const QString& password,
        const QByteArray& salt
    );

    static bool encrypt(
        const QByteArray& plaintext,
        const QByteArray& key,
        QByteArray& ciphertext,
        QByteArray& nonce,
        QByteArray& tag
    );

    static bool decrypt(
        const QByteArray& ciphertext,
        const QByteArray& key,
        const QByteArray& nonce,
        const QByteArray& tag,
        QByteArray& plaintext
    );
};

#endif