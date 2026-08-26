#ifndef PASSWORDENTRY_H
#define PASSWORDENTRY_H

#include <QString>

class PasswordEntry
{
private:
    int id;
    QString website;
    QString username;
    QString password;

public:
    PasswordEntry();

    PasswordEntry(int id,
                  const QString& website,
                  const QString& username,
                  const QString& password);

    int getId() const;

    QString getWebsite() const;
    QString getUsername() const;
    QString getPassword() const;

    void setWebsite(const QString& website);
    void setUsername(const QString& username);
    void setPassword(const QString& password);
};

#endif