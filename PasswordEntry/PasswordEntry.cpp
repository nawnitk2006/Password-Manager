#include "PasswordEntry.h"

PasswordEntry::PasswordEntry()
    : id(0),
      website(""),
      username(""),
      password("")
{
}

PasswordEntry::PasswordEntry(int id,
                             const QString& website,
                             const QString& username,
                             const QString& password)
    : id(id),
      website(website),
      username(username),
      password(password)
{
}

int PasswordEntry::getId() const
{
    return id;
}

QString PasswordEntry::getWebsite() const
{
    return website;
}

QString PasswordEntry::getUsername() const
{
    return username;
}

QString PasswordEntry::getPassword() const
{
    return password;
}

void PasswordEntry::setWebsite(const QString& website)
{
    this->website = website;
}

void PasswordEntry::setUsername(const QString& username)
{
    this->username = username;
}

void PasswordEntry::setPassword(const QString& password)
{
    this->password = password;
}