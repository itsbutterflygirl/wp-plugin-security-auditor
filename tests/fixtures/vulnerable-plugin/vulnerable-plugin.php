<?php
/**
 * Plugin Name: Vulnerable Fixture (test data — never install)
 * Description: Deliberately insecure code used only to test the auditor.
 */

// 1. Unauthenticated AJAX that writes an option from raw input.
add_action( 'wp_ajax_nopriv_save_setting', 'vuln_save_setting' );
function vuln_save_setting() {
	$value = $_POST['value'];
	update_option( 'vuln_setting', $value );
	wp_send_json_success();
}

// 2. Unauthenticated admin-post + SQL interpolation + unescaped echo.
add_action( 'admin_post_nopriv_lookup', 'vuln_lookup' );
function vuln_lookup() {
	global $wpdb;
	$id      = $_GET['id'];
	$results = $wpdb->get_results( "SELECT * FROM wp_items WHERE id = $id" );
	echo $id;
}

// 3. Public REST write route.
add_action( 'rest_api_init', function () {
	register_rest_route( 'vuln/v1', '/items', array(
		'methods'             => 'POST',
		'callback'            => 'vuln_create_item',
		'permission_callback' => '__return_true',
	) );
} );
function vuln_create_item() {
	delete_option( 'vuln_setting' );
	return array( 'ok' => true );
}

// 4. REST route with no permission_callback at all.
add_action( 'rest_api_init', function () {
	register_rest_route( 'vuln/v1', '/public', array(
		'methods'  => 'GET',
		'callback' => 'vuln_public',
	) );
} );
function vuln_public() {
	return array( 'ok' => true );
}

// 5. Authenticated handler: state change, no nonce, no capability check.
add_action( 'wp_ajax_delete_thing', 'vuln_delete_thing' );
function vuln_delete_thing() {
	$thing_id = $_POST['thing_id'];
	wp_delete_post( $thing_id );
	wp_send_json_success();
}

// 6. Payment webhook: public, no signature verification.
add_action( 'wp_ajax_nopriv_payment_webhook', 'vuln_payment_webhook' );
function vuln_payment_webhook() {
	$order_id = $_POST['order_id'];
	update_option( 'last_paid_order', $order_id );
	wp_send_json_success();
}

// 7. Unvalidated upload trusting the client filename.
function vuln_upload() {
	$name = $_FILES['file']['name'];
	move_uploaded_file( $_FILES['file']['tmp_name'], '/uploads/' . $name );
}

// 8. Dangerous sink on request data.
function vuln_unserialize() {
	$data = $_COOKIE['prefs'];
	return unserialize( $data );
}

add_action( 'rest_api_init', function () {
	register_rest_route( 'vuln/v1', '/settings', array(
		'methods'             => 'POST',
		'callback'            => 'vuln_update_settings',
		'permission_callback' => 'is_user_logged_in',
	) );
} );
function vuln_update_settings() {
	update_option( 'vuln_setting', 'changed' );
	return array( 'ok' => true );
}
