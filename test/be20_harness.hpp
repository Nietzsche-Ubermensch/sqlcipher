#pragma once
/**
 * be20_harness.hpp — BE20 single-threaded scanner validation helpers
 *
 * Provides:
 *   validate()        — run scanner on an image file, verify detected Features
 *   validate_files()  — binary-exact comparison of two output files
 *
 * Requires: Catch2 v3, C++17 (<filesystem>)
 *
 * Usage (see be20_aes256.cpp for full examples):
 *
 *   #include "be20_harness.hpp"
 *
 *   TEST_CASE("AES-256 schedule at known offset", "[aes256]") {
 *       std::vector<Feature> expected = {
 *           {"aes_keys", Feature("sched_0", 0x1000)}
 *       };
 *       auto outdir = validate("images/aes256_clean.bin", expected);
 *   }
 */

#include <catch2/catch_all.hpp>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

// ---------------------------------------------------------------------------
// Feature — minimal descriptor for an expected scanner finding
// ---------------------------------------------------------------------------
struct Feature {
    std::string name;     ///< logical name used in error messages
    uint64_t    offset;   ///< byte offset within the image where the feature lives

    Feature() = default;
    Feature(std::string name_, uint64_t offset_)
        : name(std::move(name_)), offset(offset_) {}
};

// A tagged expected finding: {feature_class_name, Feature}
using ExpectedFinding = std::pair<std::string, Feature>;

// ---------------------------------------------------------------------------
// validate_files — binary comparison of two files with byte-level diagnostics
// ---------------------------------------------------------------------------
/**
 * Compares every byte of two files.  Fails the current Catch2 test with a
 * descriptive message on the first differing byte.
 *
 * @param path0  Reference (expected) file path.
 * @param path1  Actual (produced) file path.
 */
inline void validate_files(const fs::path& path0, const fs::path& path1) {
    std::ifstream in0(path0, std::ios::binary);
    REQUIRE_MESSAGE(in0.is_open(),
        "validate_files: could not open reference file: " << path0.string());

    std::ifstream in1(path1, std::ios::binary);
    REQUIRE_MESSAGE(in1.is_open(),
        "validate_files: could not open actual file: " << path1.string());

    std::uintmax_t byte_index = 0;
    char ref_byte, act_byte;

    while (in0.get(ref_byte)) {
        if (!in1.get(act_byte)) {
            FAIL("validate_files: actual file is shorter than reference at byte "
                 << byte_index
                 << "  ref=" << path0.string()
                 << "  actual=" << path1.string());
        }

        if (ref_byte != act_byte) {
            FAIL("validate_files: mismatch at byte offset 0x"
                 << std::hex << byte_index
                 << "  expected=0x" << (static_cast<unsigned>(ref_byte) & 0xff)
                 << "  actual=0x"   << (static_cast<unsigned>(act_byte)  & 0xff)
                 << "  ref_file=" << path0.string()
                 << "  act_file=" << path1.string());
        }

        ++byte_index;
    }

    if (in1.get(act_byte)) {
        FAIL("validate_files: actual file is longer than reference starting at byte "
             << byte_index);
    }
}

// ---------------------------------------------------------------------------
// ScannerResult — lightweight placeholder for real scanner output
//
// Replace run_scanner_on_image() and ScannerResult with your actual scanner
// integration once the binary interface is settled.
// ---------------------------------------------------------------------------
struct ScannerResult {
    /// Findings produced by the scanner: {class_name → {name, offset}}
    std::vector<ExpectedFinding> findings;

    /// Directory where the scanner wrote its output artefacts
    fs::path output_dir;
};

/**
 * Stub: replace with real invocation of the BE20 scanner binary / library.
 *
 * Minimal contract:
 *   - Receives the path to a binary image.
 *   - Returns a ScannerResult whose findings vector is populated.
 *   - Creates output_dir and writes any artefact files there.
 */
inline ScannerResult run_scanner_on_image(const fs::path& image_path) {
    // TODO: replace stub with real scanner call, e.g.:
    //   std::string cmd = scanner_bin + " --output " + outdir.string()
    //                   + " " + image_path.string();
    //   int rc = std::system(cmd.c_str());
    //   REQUIRE(rc == 0);
    (void)image_path;
    return ScannerResult{};
}

// ---------------------------------------------------------------------------
// validate — core harness entry point
// ---------------------------------------------------------------------------
/**
 * Runs the scanner on @p image_fname and asserts that every entry in
 * @p expected is present in the scanner's findings.
 *
 * @param image_fname  Path to the binary image (relative to CWD or absolute).
 * @param expected     Vector of {class_name, Feature} pairs the scanner must find.
 * @returns            The output directory produced by the scanner run,
 *                     so callers can inspect artefacts with validate_files().
 */
inline fs::path validate(const fs::path&                    image_fname,
                         const std::vector<ExpectedFinding>& expected) {
    // 1. Confirm the image exists before invoking the scanner.
    REQUIRE_MESSAGE(fs::exists(image_fname),
        "validate: image file not found: " << image_fname.string());

    // 2. Run the scanner.
    ScannerResult result = run_scanner_on_image(image_fname);

    // 3. For every expected finding, verify the scanner produced a matching entry.
    for (const auto& [class_name, feature] : expected) {
        bool found = false;

        for (const auto& [found_class, found_feature] : result.findings) {
            if (found_class == class_name &&
                found_feature.name   == feature.name &&
                found_feature.offset == feature.offset) {
                found = true;
                break;
            }
        }

        // Build a descriptive offset label for the failure message.
        std::ostringstream offset_name;
        offset_name << class_name << ":" << feature.name
                    << "@0x" << std::hex << feature.offset;

        REQUIRE_MESSAGE(found,
            "validate: expected finding not detected — " << offset_name.str()
            << "  image=" << image_fname.string());
    }

    return result.output_dir;
}
