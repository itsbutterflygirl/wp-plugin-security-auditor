<?php
/**
 * Plugin Name: Safe Fixture (test data)
 * Description: The same features written the WordPress-secure way.
 */

// Authenticated AJAX: nonce + capability + sanitised input.
add_action( 'wp_ajax_save_setting', 'safe_save_setting' );
function safe_save_setting() {
	check_ajax_referer( 'safe_save_setting' );
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_send_json_error( null, 403 );
	}
	$value = sanitize_text_field( wp_unslash( $_POST['value'] ?? '' ) );
	update_option( 'safe_setting', $value );
	wp_send_json_success();
}

// Prepared query + escaped output.
function safe_lookup() {
	global $wpdb;
	$id      = absint( $_GET['id'] ?? 0 );
	$results = $wpdb->get_results(
		$wpdb->prepare( 'SELECT * FROM wp_items WHERE id = %d', $id )
	);
	echo esc_html( (string) $id );
	return $results;
}

// REST route with a real permission callback.
add_action( 'rest_api_init', function () {
	register_rest_route( 'safe/v1', '/items', array(
		'methods'             => 'POST',
		'callback'            => 'safe_create_item',
		'permission_callback' => function () {
			return current_user_can( 'edit_posts' );
		},
	) );
} );
function safe_create_item() {
	return array( 'ok' => true );
}

// Webhook with signature verification before any state change.
add_action( 'wp_ajax_nopriv_payment_webhook', 'safe_payment_webhook' );
function safe_payment_webhook() {
	$payload   = file_get_contents( 'php://input' );
	$signature = sanitize_text_field(
		wp_unslash( $_SERVER['HTTP_X_SIGNATURE'] ?? '' )
	);
	$expected  = hash_hmac( 'sha256', $payload, SAFE_WEBHOOK_SECRET );
	if ( ! hash_equals( $expected, $signature ) ) {
		wp_send_json_error( null, 401 );
	}
	$order_id = absint( $_POST['order_id'] ?? 0 );
	update_option( 'last_paid_order', $order_id );
	wp_send_json_success();
}

// Upload through WordPress validation.
function safe_upload() {
	check_admin_referer( 'safe_upload' );
	if ( ! current_user_can( 'upload_files' ) ) {
		return;
	}
	$file = wp_handle_upload(
		$_FILES['file'],
		array( 'test_form' => false )
	);
	return $file;
}
