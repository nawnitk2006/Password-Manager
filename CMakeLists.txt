cmake_minimum_required(VERSION 3.16)

project(PasswordManager)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Enable Qt automatic tools such as MOC.
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTORCC ON)

find_package(Qt6 REQUIRED COMPONENTS Widgets Sql)

add_executable(PasswordManager
    main.cpp
    PasswordEntry/PasswordEntry.cpp
    Database/Database.cpp
    Encryption/Encryption.cpp
    Authentication/Authentication.cpp
    "Qt GUI/LoginWindow.cpp"
    "Qt GUI/Dashboard.cpp"
)

target_link_libraries(PasswordManager
    Qt6::Widgets
    Qt6::Sql
    bcrypt
)