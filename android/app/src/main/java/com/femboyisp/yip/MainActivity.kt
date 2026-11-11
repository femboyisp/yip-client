package com.femboyisp.yip

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import com.femboyisp.yip.ui.screens.MainScreen
import com.femboyisp.yip.ui.theme.YipTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        setContent {
            YipTheme {
                MainScreen()
            }
        }
    }
}
