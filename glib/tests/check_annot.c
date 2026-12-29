/*
 * testing program for the annotations
 */

#include <poppler.h>

static void test_free_text_color(void)
{
    GFile *file = g_file_new_for_path(TESTDATADIR "/unittestcases/freetext_colors.pdf");
    GError *error = NULL;
    PopplerDocument *doc;
    PopplerPage *page;
    GList *annots;
    PopplerAnnotMapping *mapping;
    PopplerColor *color;

    doc = poppler_document_new_from_gfile(file, NULL, NULL, &error);
    g_assert_no_error(error);
    page = poppler_document_get_page(doc, 0);

    /* The color of the second annotation is CMYK */
    g_test_expect_message("Poppler", G_LOG_LEVEL_WARNING, "Unsupported Annot Color: colorCMYK");
    annots = poppler_page_get_annot_mapping(page);
    g_test_assert_expected_messages();
    g_assert_cmpuint(g_list_length(annots), ==, 2);

    for (GList *l = annots; l; l = l->next) {
        mapping = l->data;
        g_assert_true(POPPLER_IS_ANNOT_FREE_TEXT(mapping->annot));
    }

    mapping = annots->data;
    color = poppler_annot_free_text_get_font_color(POPPLER_ANNOT_FREE_TEXT(mapping->annot));
    g_assert_cmpuint(color->red, ==, 65535);
    g_assert_cmpuint(color->green, ==, 0);
    g_assert_cmpuint(color->blue, ==, 0);
    poppler_color_free(color);

    poppler_page_free_annot_mapping(annots);
    g_object_unref(page);
    g_object_unref(doc);
    g_object_unref(file);
}

int main(int argc, char *argv[])
{
    g_test_init(&argc, &argv, NULL);

    g_test_add_func("/annot/free-text-color", test_free_text_color);

    return g_test_run();
}
