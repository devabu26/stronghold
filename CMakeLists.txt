cmake_minimum_required(VERSION 3.5)
project(stronghold C CXX)

# Automatically create moc files
set(CMAKE_AUTOMOC ON)

find_package(Qt5Core REQUIRED)
find_package(Qt5Gui REQUIRED)
find_package(Qt5Qml REQUIRED)
find_package(Qt5Quick REQUIRED)
find_package(Qt5QuickControls2 REQUIRED)
find_package(Qt5Multimedia REQUIRED)
find_package(Qt5Network REQUIRED)

find_path(POPPLER_QT5_INCLUDE_DIR poppler-qt5.h PATH_SUFFIXES poppler/qt5)
find_library(POPPLER_QT5_LIBRARY NAMES poppler-qt5)
find_library(POPPLER_LIBRARY NAMES poppler)
if(NOT POPPLER_QT5_INCLUDE_DIR OR NOT POPPLER_QT5_LIBRARY OR NOT POPPLER_LIBRARY)
    message(FATAL_ERROR "Poppler Qt5 development files are required for the built-in PDF reader")
endif()

execute_process(
    COMMAND dpkg-architecture -qDEB_HOST_MULTIARCH
    OUTPUT_VARIABLE ARCH_TRIPLET
    OUTPUT_STRIP_TRAILING_WHITESPACE
)
set(QT_IMPORTS_DIR "lib/${ARCH_TRIPLET}")

find_path(SODIUM_INCLUDE_DIR sodium.h)
find_library(SODIUM_LIBRARY NAMES sodium)
find_path(ARCHIVE_INCLUDE_DIR archive.h)
find_library(ARCHIVE_LIBRARY NAMES archive)
if(NOT SODIUM_INCLUDE_DIR OR NOT SODIUM_LIBRARY)
    message(FATAL_ERROR "libsodium development files are required")
endif()
if(NOT ARCHIVE_INCLUDE_DIR OR NOT ARCHIVE_LIBRARY)
    message(FATAL_ERROR "libarchive development files are required for ZIP folder import")
endif()

set(PROJECT_NAME "stronghold")
set(FULL_PROJECT_NAME "stronghold.madabu")
set(DATA_DIR /)
set(DESKTOP_FILE_NAME ${PROJECT_NAME}.desktop)



configure_file(manifest.json.in ${CMAKE_CURRENT_BINARY_DIR}/manifest.json)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/manifest.json DESTINATION ${CMAKE_INSTALL_PREFIX})
install(FILES ${PROJECT_NAME}.apparmor DESTINATION ${DATA_DIR})
install(FILES assets/logo.svg assets/folder-plus.svg DESTINATION assets)

qt5_add_resources(QT_RESOURCES qml/qml.qrc)
qt5_add_resources(QT_RESOURCES assets/assets.qrc)
add_executable(${PROJECT_NAME}
    main.cpp
    backend/CryptoManager.cpp
    backend/VaultStorage.cpp
    backend/VaultManager.cpp
    backend/VideoPlaybackReader.cpp
    backend/VideoPlaybackServer.cpp
    ${QT_RESOURCES}
)
target_include_directories(${PROJECT_NAME} PRIVATE ${SODIUM_INCLUDE_DIR} ${ARCHIVE_INCLUDE_DIR})
target_include_directories(${PROJECT_NAME} SYSTEM PRIVATE ${POPPLER_QT5_INCLUDE_DIR})
set_target_properties(${PROJECT_NAME} PROPERTIES LINK_FLAGS_RELEASE -s)
target_link_libraries(${PROJECT_NAME} Qt5::Gui Qt5::Qml Qt5::Quick Qt5::QuickControls2 Qt5::Multimedia Qt5::Network ${SODIUM_LIBRARY} ${ARCHIVE_LIBRARY} ${POPPLER_QT5_LIBRARY} ${POPPLER_LIBRARY})

# Keep the About dialog version synchronised with manifest.json.in.
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/manifest.json.in" MANIFEST_VERSION_LINE
    REGEX "\"version\"")
string(REGEX MATCH "\"version\"[ \t]*:[ \t]*\"([^\"]+)\"" _ "${MANIFEST_VERSION_LINE}")
set(STRONGHOLD_VERSION "${CMAKE_MATCH_1}")
if(NOT STRONGHOLD_VERSION)
    message(FATAL_ERROR "Could not determine Stronghold version from manifest.json.in")
endif()
target_compile_definitions(${PROJECT_NAME} PRIVATE STRONGHOLD_VERSION="${STRONGHOLD_VERSION}")
install(TARGETS ${PROJECT_NAME} RUNTIME DESTINATION ${CMAKE_INSTALL_PREFIX})

# Optional unit tests. Keep them out of production app builds unless requested.
option(STRONGHOLD_BUILD_TESTS "Build Stronghold cryptographic unit tests" OFF)
if(STRONGHOLD_BUILD_TESTS)
    enable_testing()
    find_package(Qt5Test REQUIRED)

    add_executable(tst_CryptoManager
        tests/tst_CryptoManager.cpp
        backend/CryptoManager.cpp
        backend/VaultStorage.cpp
    )
    target_include_directories(tst_CryptoManager PRIVATE ${SODIUM_INCLUDE_DIR})
    target_link_libraries(tst_CryptoManager
        Qt5::Core
        Qt5::Test
        ${SODIUM_LIBRARY}
    )
    add_test(NAME CryptoManagerTests COMMAND tst_CryptoManager)

    add_executable(tst_VaultStorage
        tests/tst_VaultStorage.cpp
        backend/CryptoManager.cpp
        backend/VaultStorage.cpp
    )
    target_include_directories(tst_VaultStorage PRIVATE ${SODIUM_INCLUDE_DIR})
    target_link_libraries(tst_VaultStorage Qt5::Core Qt5::Test ${SODIUM_LIBRARY})
    add_test(NAME VaultStorageTests COMMAND tst_VaultStorage)

    add_executable(tst_VaultManager
        tests/tst_VaultManager.cpp
        backend/CryptoManager.cpp
        backend/VaultStorage.cpp
        backend/VaultManager.cpp
        backend/VideoPlaybackReader.cpp
        backend/VideoPlaybackServer.cpp
    )
    target_include_directories(tst_VaultManager PRIVATE
        ${SODIUM_INCLUDE_DIR}
        ${ARCHIVE_INCLUDE_DIR}
    )
    target_include_directories(tst_VaultManager SYSTEM PRIVATE ${POPPLER_QT5_INCLUDE_DIR})
    target_link_libraries(tst_VaultManager
        Qt5::Core Qt5::Gui Qt5::Multimedia Qt5::Network Qt5::Test
        ${SODIUM_LIBRARY} ${ARCHIVE_LIBRARY}
        ${POPPLER_QT5_LIBRARY} ${POPPLER_LIBRARY}
    )
    add_test(NAME VaultManagerTests COMMAND tst_VaultManager)
endif()

# Optional libFuzzer targets for parser and authenticated-record robustness.
# These are intentionally separate from normal builds and require Clang.
option(STRONGHOLD_BUILD_FUZZERS "Build optional libFuzzer security targets" OFF)
if(STRONGHOLD_BUILD_FUZZERS)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "STRONGHOLD_BUILD_FUZZERS requires Clang with libFuzzer support")
    endif()

    function(add_stronghold_fuzzer target source)
        add_executable(${target}
            ${source}
            backend/CryptoManager.cpp
        )
        target_include_directories(${target} PRIVATE ${SODIUM_INCLUDE_DIR})
        target_link_libraries(${target} Qt5::Core ${SODIUM_LIBRARY})
        set_target_properties(${target} PROPERTIES
            COMPILE_FLAGS "-fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer"
            LINK_FLAGS "-fsanitize=fuzzer,address,undefined"
        )
    endfunction()

    add_stronghold_fuzzer(fuzz_vault_envelope tests/fuzz_vault_envelope.cpp)
    add_stronghold_fuzzer(fuzz_encrypted_record tests/fuzz_encrypted_record.cpp)
    add_stronghold_fuzzer(fuzz_encrypted_stream tests/fuzz_encrypted_stream.cpp)
endif()

# Translations
file(GLOB_RECURSE I18N_SRC_FILES RELATIVE ${CMAKE_CURRENT_SOURCE_DIR}/po qml/*.qml qml/*.js)
list(APPEND I18N_SRC_FILES ${DESKTOP_FILE_NAME}.in.h)

find_program(INTLTOOL_MERGE intltool-merge)
if(NOT INTLTOOL_MERGE)
    message(FATAL_ERROR "Could not find intltool-merge, please install the intltool package")
endif()
find_program(INTLTOOL_EXTRACT intltool-extract)
if(NOT INTLTOOL_EXTRACT)
    message(FATAL_ERROR "Could not find intltool-extract, please install the intltool package")
endif()

add_custom_target(${DESKTOP_FILE_NAME} ALL
    COMMENT "Merging translations into ${DESKTOP_FILE_NAME}..."
    COMMAND LC_ALL=C ${INTLTOOL_MERGE} -d -u ${CMAKE_SOURCE_DIR}/po ${CMAKE_SOURCE_DIR}/${DESKTOP_FILE_NAME}.in ${DESKTOP_FILE_NAME}
    COMMAND sed -i 's/${PROJECT_NAME}-//g' ${CMAKE_CURRENT_BINARY_DIR}/${DESKTOP_FILE_NAME}
)

install(FILES ${CMAKE_CURRENT_BINARY_DIR}/${DESKTOP_FILE_NAME} DESTINATION ${DATA_DIR})

add_subdirectory(po)
add_subdirectory(plugins)

# Make source files visible in qtcreator
file(GLOB_RECURSE PROJECT_SRC_FILES
    RELATIVE ${CMAKE_CURRENT_SOURCE_DIR}
    qml/*.qml
    qml/*.js
    src/*
    *.json
    *.json.in
    *.apparmor
    *.desktop.in
)

add_custom_target(${PROJECT_NAME}_FILES ALL SOURCES ${PROJECT_SRC_FILES})

